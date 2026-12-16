use std::collections::BTreeMap;
use std::fmt::{self, Debug};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
#[cfg(unix)]
use tokio::process::Child;
use tokio::process::{ChildStderr, ChildStdin, ChildStdout, Command};

use scorchkit_core::error::{Result, ScorchError};

#[cfg(windows)]
mod windows_owned_process;
#[cfg(windows)]
#[doc(hidden)]
pub use windows_owned_process::{spawn_owned_process, stop_owned_process, OwnedProcess};

/// Default maximum captured bytes for each child-process output stream.
pub const DEFAULT_TOOL_OUTPUT_LIMIT_BYTES: usize = 8_388_608;

/// Sentinel used when process infrastructure fails before yielding an exit status.
const TOOL_INFRASTRUCTURE_FAILURE_STATUS: i32 = -1;

/// Whether a tool invocation requires a successful process exit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitPolicy {
    /// A non-zero exit status is an infrastructure failure.
    RequireSuccess,
    /// Return captured output for any exit status.
    AllowNonZero,
    /// Return captured output only for one of the explicitly accepted exit codes.
    ///
    /// Codes are sorted and deduplicated by [`ToolInvocation::accepting`]. An empty set accepts no
    /// exit status and therefore fails closed.
    AcceptedCodes(Vec<i32>),
}

/// Whether a child process inherits the parent environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvironmentPolicy {
    /// Preserve the current process environment and apply declared overrides.
    Inherit,
    /// Clear the environment before applying declared values.
    Clear,
}

/// Complete, owned description of one external tool execution.
#[derive(Clone, PartialEq, Eq)]
pub struct ToolInvocation {
    /// Requested executable name or path.
    pub program: String,
    /// Argument vector passed without shell interpretation.
    pub args: Vec<String>,
    /// Maximum wall-clock execution time.
    pub timeout: Duration,
    /// Exit-status handling policy.
    pub exit_policy: ExitPolicy,
    /// Maximum captured bytes for each of stdout and stderr.
    pub output_limit_bytes: usize,
    /// Optional bytes written to the child's standard input before EOF.
    pub stdin: Option<Vec<u8>>,
    /// Parent-environment handling policy.
    pub environment_policy: EnvironmentPolicy,
    /// Explicit environment values applied after the inheritance policy.
    pub environment: BTreeMap<String, String>,
    /// Optional working directory for the child process.
    pub working_directory: Option<PathBuf>,
    /// Optional recursive budget for files owned by this invocation.
    pub artifact_budget: Option<ArtifactBudget>,
}

/// Recursive file-count and byte budget for one already-created owned directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactBudget {
    pub root: PathBuf,
    pub max_bytes: u64,
    pub max_files: u64,
}

impl ArtifactBudget {
    #[must_use]
    pub fn new(root: impl Into<PathBuf>, max_bytes: u64, max_files: u64) -> Self {
        Self { root: root.into(), max_bytes, max_files }
    }
}

impl Debug for ToolInvocation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ToolInvocation")
            .field("program", &self.program)
            .field("args", &self.args)
            .field("timeout", &self.timeout)
            .field("exit_policy", &self.exit_policy)
            .field("output_limit_bytes", &self.output_limit_bytes)
            .field("stdin_bytes", &self.stdin.as_ref().map(Vec::len))
            .field("environment_policy", &self.environment_policy)
            .field("environment_names", &self.environment.keys().collect::<Vec<_>>())
            .field("working_directory", &self.working_directory)
            .field("artifact_budget", &self.artifact_budget)
            .finish()
    }
}

impl ToolInvocation {
    /// Build an invocation that requires a zero exit status.
    #[must_use]
    pub fn strict(program: &str, args: &[&str], timeout: Duration) -> Self {
        Self::new(program, args, timeout, ExitPolicy::RequireSuccess)
    }

    /// Build an invocation that captures normal non-zero finding exits.
    #[must_use]
    pub fn lenient(program: &str, args: &[&str], timeout: Duration) -> Self {
        Self::new(program, args, timeout, ExitPolicy::AllowNonZero)
    }

    /// Build an invocation that accepts exactly the supplied process exit codes.
    #[must_use]
    pub fn accepting(
        program: &str,
        args: &[&str],
        timeout: Duration,
        accepted_codes: &[i32],
    ) -> Self {
        let mut accepted_codes = accepted_codes.to_vec();
        accepted_codes.sort_unstable();
        accepted_codes.dedup();
        Self::new(program, args, timeout, ExitPolicy::AcceptedCodes(accepted_codes))
    }

    /// Build a strict invocation from already-owned arguments.
    #[must_use]
    pub fn strict_owned(program: impl Into<String>, args: Vec<String>, timeout: Duration) -> Self {
        Self::new_owned(program.into(), args, timeout, ExitPolicy::RequireSuccess)
    }

    /// Build an exact-exit invocation from already-owned arguments.
    #[must_use]
    pub fn accepting_owned(
        program: impl Into<String>,
        args: Vec<String>,
        timeout: Duration,
        accepted_codes: &[i32],
    ) -> Self {
        let mut accepted_codes = accepted_codes.to_vec();
        accepted_codes.sort_unstable();
        accepted_codes.dedup();
        Self::new_owned(program.into(), args, timeout, ExitPolicy::AcceptedCodes(accepted_codes))
    }

    fn new(program: &str, args: &[&str], timeout: Duration, exit_policy: ExitPolicy) -> Self {
        Self::new_owned(
            program.to_string(),
            args.iter().map(|argument| (*argument).to_string()).collect(),
            timeout,
            exit_policy,
        )
    }

    const fn new_owned(
        program: String,
        args: Vec<String>,
        timeout: Duration,
        exit_policy: ExitPolicy,
    ) -> Self {
        Self {
            program,
            args,
            timeout,
            exit_policy,
            output_limit_bytes: DEFAULT_TOOL_OUTPUT_LIMIT_BYTES,
            stdin: None,
            environment_policy: EnvironmentPolicy::Inherit,
            environment: BTreeMap::new(),
            working_directory: None,
            artifact_budget: None,
        }
    }

    /// Override the per-stream output limit.
    #[must_use]
    pub const fn with_output_limit(mut self, output_limit_bytes: usize) -> Self {
        self.output_limit_bytes = output_limit_bytes;
        self
    }

    /// Supply owned standard-input bytes to the child.
    #[must_use]
    pub fn with_stdin(mut self, stdin: impl Into<Vec<u8>>) -> Self {
        self.stdin = Some(stdin.into());
        self
    }

    /// Clear the parent environment before applying declared values.
    #[must_use]
    pub const fn with_clean_environment(mut self) -> Self {
        self.environment_policy = EnvironmentPolicy::Clear;
        self
    }

    /// Add or replace one explicit child-process environment value.
    #[must_use]
    pub fn with_environment(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.environment.insert(name.into(), value.into());
        self
    }

    /// Set the working directory used by the child process.
    #[must_use]
    pub fn with_working_directory(mut self, path: impl Into<PathBuf>) -> Self {
        self.working_directory = Some(path.into());
        self
    }

    /// Monitor an already-created owned directory and stop the process on budget exhaustion.
    #[must_use]
    pub fn with_artifact_budget(mut self, budget: ArtifactBudget) -> Self {
        self.artifact_budget = Some(budget);
        self
    }
}

/// Output from running an external tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOutput {
    /// Captured standard output.
    pub stdout: String,
    /// Captured standard error.
    pub stderr: String,
    /// Child exit status, or `-1` when the platform supplied none.
    pub exit_code: i32,
    /// Wall-clock execution duration.
    pub duration: Duration,
    /// Canonical executable path selected for this invocation.
    pub resolved_program: PathBuf,
}

/// Injectable external-process boundary used by scan and code contexts.
#[async_trait]
pub trait ToolExecutor: Debug + Send + Sync {
    /// Execute one fully specified invocation.
    async fn execute(&self, invocation: ToolInvocation) -> Result<ToolOutput>;
}

/// Production executor backed by `tokio::process::Command`.
#[derive(Debug, Default)]
pub struct SystemToolExecutor;

/// RAII ownership for the Unix process group created for one external tool.
///
/// On Unix, dropping this guard sends `SIGKILL` to the whole group, including
/// descendants that outlive or detach from the direct child. The direct child
/// still uses Tokio's `kill_on_drop` as a platform fallback.
#[derive(Debug)]
#[doc(hidden)]
#[cfg(unix)]
pub struct OwnedProcessGroup {
    process_group: Option<rustix::process::Pid>,
}

#[cfg(unix)]
impl OwnedProcessGroup {
    #[doc(hidden)]
    pub fn for_child(child: &Child) -> Self {
        let process_group = child
            .id()
            .and_then(|raw| i32::try_from(raw).ok())
            .and_then(rustix::process::Pid::from_raw);
        Self { process_group }
    }

    fn terminate(&mut self) -> std::io::Result<()> {
        let Some(process_group) = self.process_group.take() else {
            return Ok(());
        };
        match rustix::process::kill_process_group(process_group, rustix::process::Signal::KILL) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => Ok(()),
            Err(error) => Err(std::io::Error::from_raw_os_error(error.raw_os_error())),
        }
    }
}

#[cfg(unix)]
impl Drop for OwnedProcessGroup {
    fn drop(&mut self) {
        let _ = self.terminate();
    }
}

/// Put a child in a fresh owned process group before it is spawned.
#[doc(hidden)]
#[cfg(unix)]
pub fn configure_owned_process_group(command: &mut tokio::process::Command) {
    command.process_group(0);
}

/// A spawned Unix process paired with the owner for its complete descendant tree.
#[derive(Debug)]
#[doc(hidden)]
#[cfg(unix)]
pub struct OwnedProcess {
    // Rust drops fields in declaration order. Keep the process-group owner before the direct child
    // so cancellation terminates descendants before Tokio applies its direct-child fallback.
    process_group: OwnedProcessGroup,
    child: Child,
}

#[cfg(unix)]
impl OwnedProcess {
    /// Take the child's piped standard output, if configured.
    #[doc(hidden)]
    pub const fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.child.stdout.take()
    }

    /// Take the child's piped standard error, if configured.
    #[doc(hidden)]
    pub const fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.child.stderr.take()
    }

    /// Take the child's piped standard input, if configured.
    #[doc(hidden)]
    pub const fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.child.stdin.take()
    }

    /// Return the direct child's process identifier while it is available.
    #[must_use]
    #[doc(hidden)]
    pub fn id(&self) -> Option<u32> {
        self.child.id()
    }

    /// Observe only the direct child without waiting for descendants.
    #[doc(hidden)]
    pub fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        self.child.try_wait()
    }

    /// Wait for only the direct child while retaining ownership of its descendants.
    #[doc(hidden)]
    pub async fn wait(&mut self) -> std::io::Result<std::process::ExitStatus> {
        self.child.wait().await
    }
}

/// Spawn a child only after configuring its Unix descendant-process owner.
#[doc(hidden)]
#[cfg(unix)]
pub fn spawn_owned_process(command: Command) -> std::io::Result<OwnedProcess> {
    let mut command = command;
    configure_owned_process_group(&mut command);
    let child = command.spawn()?;
    let process_group = OwnedProcessGroup::for_child(&child);
    Ok(OwnedProcess { process_group, child })
}

/// Terminate and reap an owned Unix child process tree.
#[doc(hidden)]
#[cfg(unix)]
pub async fn stop_owned_process(child: &mut OwnedProcess) -> std::io::Result<()> {
    let child_already_exited = child.try_wait()?.is_some();
    let group_result = child.process_group.terminate();
    match group_stop_disposition(child_already_exited, &group_result) {
        GroupStopDisposition::WaitForChild => {}
        GroupStopDisposition::ObserveExitRace => {
            // The child can exit after `try_wait` but before `killpg`. macOS may report EPERM
            // while that exited process is still being reaped. Bound the observation window so
            // a genuine permission failure on a live process cannot hang session shutdown.
            return match tokio::time::timeout(Duration::from_secs(1), child.wait()).await {
                Ok(wait_result) => {
                    reconcile_process_stop(true, group_result, wait_result.map(|_| ()))
                }
                Err(_) => group_result,
            };
        }
        GroupStopDisposition::ReturnError => return group_result,
    }

    let wait_result = child.wait().await.map(|_| ());
    reconcile_process_stop(child_already_exited, group_result, wait_result)
}

#[cfg(unix)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GroupStopDisposition {
    WaitForChild,
    ObserveExitRace,
    ReturnError,
}

#[cfg(unix)]
fn group_stop_disposition(
    child_already_exited: bool,
    group_result: &std::io::Result<()>,
) -> GroupStopDisposition {
    match group_result {
        Ok(()) => GroupStopDisposition::WaitForChild,
        Err(_) if child_already_exited => GroupStopDisposition::WaitForChild,
        Err(error) if ignorable_group_termination_error(true, error) => {
            GroupStopDisposition::ObserveExitRace
        }
        Err(_) => GroupStopDisposition::ReturnError,
    }
}

#[cfg(unix)]
fn reconcile_process_stop(
    child_already_exited: bool,
    group_result: std::io::Result<()>,
    wait_result: std::io::Result<()>,
) -> std::io::Result<()> {
    match group_result {
        Ok(()) => wait_result,
        #[cfg(unix)]
        Err(error) if ignorable_group_termination_error(child_already_exited, &error) => {
            wait_result
        }
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn ignorable_group_termination_error(child_already_exited: bool, error: &std::io::Error) -> bool {
    child_already_exited && error.raw_os_error() == Some(rustix::io::Errno::PERM.raw_os_error())
}

#[async_trait]
impl ToolExecutor for SystemToolExecutor {
    async fn execute(&self, invocation: ToolInvocation) -> Result<ToolOutput> {
        execute_system(invocation).await
    }
}

/// Return whether an executable name or explicit path resolves through the
/// same rules used by [`SystemToolExecutor`].
#[must_use]
#[doc(hidden)]
pub fn is_tool_available(tool: &str) -> bool {
    resolve_tool_path(tool).is_ok()
}

/// Return the declared executable only when a tool-backed module cannot run.
#[must_use]
#[doc(hidden)]
pub fn missing_required_tool(
    requires_external_tool: bool,
    required_tool: Option<&str>,
) -> Option<&str> {
    if !requires_external_tool {
        return None;
    }
    required_tool.filter(|tool| !is_tool_available(tool))
}

async fn execute_system(invocation: ToolInvocation) -> Result<ToolOutput> {
    execute_system_with_spawner(invocation, spawn_owned_process).await
}

async fn execute_system_with_spawner<Spawn>(
    invocation: ToolInvocation,
    spawn: Spawn,
) -> Result<ToolOutput>
where
    Spawn: FnOnce(Command) -> std::io::Result<OwnedProcess>,
{
    let resolved_program = resolve_tool_path(&invocation.program)?;
    if let Some(budget) = &invocation.artifact_budget {
        validate_artifact_root(budget)?;
        enforce_artifact_budget(&invocation.program, budget)?;
    }
    let started = Instant::now();
    let mut command = tokio::process::Command::new(&resolved_program);
    if invocation.environment_policy == EnvironmentPolicy::Clear {
        command.env_clear();
    }
    command.envs(&invocation.environment);
    if let Some(working_directory) = &invocation.working_directory {
        command.current_dir(working_directory);
    }
    command
        .args(&invocation.args)
        .stdin(if invocation.stdin.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let mut child = spawn(command).map_err(|error| ScorchError::ToolFailed {
        tool: invocation.program.clone(),
        status: TOOL_INFRASTRUCTURE_FAILURE_STATUS,
        stderr: error.to_string(),
    })?;
    let stdout = child.take_stdout().ok_or_else(|| ScorchError::ToolFailed {
        tool: invocation.program.clone(),
        status: TOOL_INFRASTRUCTURE_FAILURE_STATUS,
        stderr: "failed to capture stdout".to_string(),
    })?;
    let stderr = child.take_stderr().ok_or_else(|| ScorchError::ToolFailed {
        tool: invocation.program.clone(),
        status: TOOL_INFRASTRUCTURE_FAILURE_STATUS,
        stderr: "failed to capture stderr".to_string(),
    })?;
    let stdin = child.take_stdin();
    let stdin_bytes = invocation.stdin.clone();

    let execution =
        coordinate_child_io(&mut child, stdout, stderr, stdin, stdin_bytes, &invocation);

    let (status, stdout, stderr, stdin) = match tokio::time::timeout(invocation.timeout, execution)
        .await
    {
        Ok(Ok(output)) => output,
        Ok(Err(error)) => {
            let _ = stop_owned_process(&mut child).await;
            return Err(error);
        }
        Err(_) => {
            let _ = stop_owned_process(&mut child).await;
            return Err(ScorchError::Cancelled {
                reason: format!("{} timed out after {:?}", invocation.program, invocation.timeout),
            });
        }
    };
    stop_owned_process(&mut child).await.map_err(|error| ScorchError::ToolFailed {
        tool: invocation.program.clone(),
        status: TOOL_INFRASTRUCTURE_FAILURE_STATUS,
        stderr: format!("failed to clean up process tree: {error}"),
    })?;
    if let Some(budget) = &invocation.artifact_budget {
        enforce_artifact_budget(&invocation.program, budget)?;
    }

    let (status, stdout, stderr) =
        collect_child_output(&invocation.program, (status, stdout, stderr, stdin))?;

    let exit_code = status.code().unwrap_or(TOOL_INFRASTRUCTURE_FAILURE_STATUS);
    let stderr = String::from_utf8_lossy(&stderr.bytes).into_owned();
    if !invocation.exit_policy.accepts(exit_code, status.success()) {
        return Err(ScorchError::ToolFailed {
            tool: invocation.program,
            status: exit_code,
            stderr,
        });
    }

    Ok(ToolOutput {
        stdout: String::from_utf8_lossy(&stdout.bytes).into_owned(),
        stderr,
        exit_code,
        duration: started.elapsed(),
        resolved_program,
    })
}

fn collect_child_output(
    tool: &str,
    outcome: ChildIoOutcome,
) -> Result<(std::process::ExitStatus, BoundedRead, BoundedRead)> {
    let (status, stdout, stderr, stdin) = outcome;
    let tool_failure = |error: std::io::Error| ScorchError::ToolFailed {
        tool: tool.to_string(),
        status: TOOL_INFRASTRUCTURE_FAILURE_STATUS,
        stderr: error.to_string(),
    };
    let status = status.map_err(&tool_failure)?;
    let stdout = stdout.map_err(&tool_failure)?;
    let stderr = stderr.map_err(tool_failure)?;
    stdin.map_err(|error| ScorchError::ToolFailed {
        tool: tool.to_string(),
        status: TOOL_INFRASTRUCTURE_FAILURE_STATUS,
        stderr: format!("failed to write tool stdin: {error}"),
    })?;
    Ok((status, stdout, stderr))
}

impl ExitPolicy {
    fn accepts(&self, exit_code: i32, succeeded: bool) -> bool {
        match self {
            Self::RequireSuccess => succeeded,
            Self::AllowNonZero => true,
            Self::AcceptedCodes(codes) => codes.binary_search(&exit_code).is_ok(),
        }
    }
}

type ChildIoOutcome = (
    std::io::Result<std::process::ExitStatus>,
    std::io::Result<BoundedRead>,
    std::io::Result<BoundedRead>,
    std::io::Result<()>,
);

async fn coordinate_child_io(
    child: &mut OwnedProcess,
    stdout: ChildStdout,
    stderr: ChildStderr,
    stdin: Option<ChildStdin>,
    stdin_bytes: Option<Vec<u8>>,
    invocation: &ToolInvocation,
) -> Result<ChildIoOutcome> {
    let write_stdin = async move {
        if let (Some(mut stdin), Some(bytes)) = (stdin, stdin_bytes) {
            stdin.write_all(&bytes).await?;
            stdin.shutdown().await?;
        }
        Ok::<(), std::io::Error>(())
    };
    let wait_child = child.wait();
    let read_stdout = read_bounded(stdout, invocation.output_limit_bytes);
    let read_stderr = read_bounded(stderr, invocation.output_limit_bytes);
    tokio::pin!(wait_child, read_stdout, read_stderr, write_stdin);
    let mut artifact_tick = tokio::time::interval(Duration::from_millis(250));
    artifact_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut status = None;
    let mut stdout = None;
    let mut stderr = None;
    let mut stdin = None;
    loop {
        tokio::select! {
            result = &mut wait_child, if status.is_none() => status = Some(result),
            result = &mut read_stdout, if stdout.is_none() => {
                reject_excess_output(&result, invocation, "stdout")?;
                stdout = Some(result);
            }
            result = &mut read_stderr, if stderr.is_none() => {
                reject_excess_output(&result, invocation, "stderr")?;
                stderr = Some(result);
            }
            result = &mut write_stdin, if stdin.is_none() => stdin = Some(result),
            _ = artifact_tick.tick(), if invocation.artifact_budget.is_some() => {
                if let Some(budget) = &invocation.artifact_budget {
                    enforce_artifact_budget(&invocation.program, budget)?;
                }
            }
        }

        if status.is_some() && stdout.is_some() && stderr.is_some() && stdin.is_some() {
            return match (status.take(), stdout.take(), stderr.take(), stdin.take()) {
                (Some(status), Some(stdout), Some(stderr), Some(stdin)) => {
                    Ok((status, stdout, stderr, stdin))
                }
                _ => Err(ScorchError::ToolFailed {
                    tool: invocation.program.clone(),
                    status: TOOL_INFRASTRUCTURE_FAILURE_STATUS,
                    stderr: "internal process coordinator state was incomplete".to_string(),
                }),
            };
        }
    }
}

fn validate_artifact_root(budget: &ArtifactBudget) -> Result<()> {
    let metadata = std::fs::symlink_metadata(&budget.root).map_err(|error| {
        ScorchError::Config(format!(
            "tool artifact root '{}' is unavailable: {error}",
            budget.root.display()
        ))
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(ScorchError::Config(format!(
            "tool artifact root '{}' must be a real directory",
            budget.root.display()
        )));
    }
    if budget.max_bytes == 0 || budget.max_files == 0 {
        return Err(ScorchError::Config(
            "tool artifact byte and file limits must be nonzero".to_string(),
        ));
    }
    Ok(())
}

fn enforce_artifact_budget(tool: &str, budget: &ArtifactBudget) -> Result<()> {
    enforce_artifact_budget_with(
        tool,
        budget,
        |directory| std::fs::read_dir(directory)?.collect::<std::io::Result<Vec<_>>>(),
        |path| std::fs::symlink_metadata(path),
    )
}

fn enforce_artifact_budget_with<ReadDirectory, ReadMetadata>(
    tool: &str,
    budget: &ArtifactBudget,
    mut read_directory: ReadDirectory,
    mut read_metadata: ReadMetadata,
) -> Result<()>
where
    ReadDirectory: FnMut(&Path) -> std::io::Result<Vec<std::fs::DirEntry>>,
    ReadMetadata: FnMut(&Path) -> std::io::Result<std::fs::Metadata>,
{
    let mut pending = vec![budget.root.clone()];
    let mut bytes = 0_u64;
    let mut files = 0_u64;
    while let Some(directory) = pending.pop() {
        let entries = match read_directory(&directory) {
            Ok(entries) => entries,
            Err(error) if vanished_artifact_directory(&error, &directory, &budget.root) => {
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            let metadata = match read_metadata(&entry.path()) {
                Ok(metadata) => metadata,
                Err(error) if vanished_artifact_entry(&error) => continue,
                Err(error) => return Err(error.into()),
            };
            files = files.saturating_add(1);
            if metadata.is_dir() && !metadata.file_type().is_symlink() {
                pending.push(entry.path());
            } else if metadata.is_file() {
                bytes = bytes.saturating_add(metadata.len());
            }
            if bytes > budget.max_bytes || files > budget.max_files {
                return Err(ScorchError::ToolArtifactLimit {
                    tool: tool.to_string(),
                    limit_bytes: budget.max_bytes,
                    limit_files: budget.max_files,
                });
            }
        }
    }
    Ok(())
}

fn vanished_artifact_directory(error: &std::io::Error, directory: &Path, root: &Path) -> bool {
    vanished_artifact_entry(error) && directory != root
}

fn vanished_artifact_entry(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound
}

fn reject_excess_output(
    output: &std::io::Result<BoundedRead>,
    invocation: &ToolInvocation,
    stream: &'static str,
) -> Result<()> {
    if output.as_ref().is_ok_and(|bounded| bounded.exceeded) {
        return Err(ScorchError::ToolOutputLimit {
            tool: invocation.program.clone(),
            stream,
            limit_bytes: invocation.output_limit_bytes,
        });
    }
    Ok(())
}

struct BoundedRead {
    bytes: Vec<u8>,
    exceeded: bool,
}

async fn read_bounded<R>(reader: R, limit: usize) -> std::io::Result<BoundedRead>
where
    R: AsyncRead + Unpin,
{
    let read_limit = u64::try_from(limit.saturating_add(1)).unwrap_or(u64::MAX);
    let mut bytes = Vec::with_capacity(limit.min(64 * 1024));
    reader.take(read_limit).read_to_end(&mut bytes).await?;
    let exceeded = bytes.len() > limit;
    bytes.truncate(limit);
    Ok(BoundedRead { bytes, exceeded })
}

/// Resolve an executable name or explicit path using the production execution rules.
///
/// # Errors
///
/// Returns [`ScorchError::ToolNotFound`] when no executable candidate exists,
/// or [`ScorchError::ToolFailed`] when a candidate cannot be canonicalized.
#[doc(hidden)]
pub fn resolve_tool_path(tool: &str) -> Result<PathBuf> {
    let requested = Path::new(tool);
    if requested.is_absolute()
        || requested.parent().is_some_and(|parent| !parent.as_os_str().is_empty())
    {
        return validate_executable(requested, tool);
    }

    if let Some(path) = std::env::var_os("PATH") {
        for directory in std::env::split_paths(&path) {
            for candidate in executable_candidates(&directory, tool) {
                if is_executable(&candidate) {
                    return canonical_executable(&candidate, tool);
                }
            }
        }
    }

    Err(ScorchError::ToolNotFound { tool: tool.to_string() })
}

fn validate_executable(path: &Path, requested: &str) -> Result<PathBuf> {
    if is_executable(path) {
        canonical_executable(path, requested)
    } else {
        Err(ScorchError::ToolNotFound { tool: requested.to_string() })
    }
}

fn canonical_executable(path: &Path, requested: &str) -> Result<PathBuf> {
    path.canonicalize().map_err(|error| ScorchError::ToolFailed {
        tool: requested.to_string(),
        status: TOOL_INFRASTRUCTURE_FAILURE_STATUS,
        stderr: error.to_string(),
    })
}

fn executable_candidates(directory: &Path, tool: &str) -> Vec<PathBuf> {
    let path_extensions = if cfg!(windows) {
        Some(
            std::env::var_os("PATHEXT")
                .unwrap_or_else(|| std::ffi::OsString::from(".COM;.EXE;.BAT;.CMD")),
        )
    } else {
        None
    };
    executable_candidates_with_extensions(directory, tool, path_extensions.as_deref())
}

fn executable_candidates_with_extensions(
    directory: &Path,
    tool: &str,
    path_extensions: Option<&std::ffi::OsStr>,
) -> Vec<PathBuf> {
    let Some(path_extensions) = path_extensions else {
        return vec![directory.join(tool)];
    };
    let requested = Path::new(tool);
    if requested.extension().is_some() {
        return vec![directory.join(requested)];
    }
    path_extensions
        .to_string_lossy()
        .split(';')
        .filter(|extension| !extension.is_empty())
        .map(|extension| directory.join(format!("{tool}{extension}")))
        .collect()
}

fn is_executable(path: &Path) -> bool {
    let Ok(metadata) = path.metadata() else {
        return false;
    };
    #[cfg(unix)]
    let unix_mode = {
        use std::os::unix::fs::PermissionsExt;
        Some(metadata.permissions().mode())
    };
    #[cfg(not(unix))]
    let unix_mode = None;
    executable_metadata_is_valid(metadata.is_file(), unix_mode)
}

const fn executable_metadata_is_valid(is_file: bool, unix_mode: Option<u32>) -> bool {
    is_file
        && match unix_mode {
            Some(mode) => mode & 0o111 != 0,
            None => true,
        }
}
