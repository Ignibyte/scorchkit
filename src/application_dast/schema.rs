use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::Read;
use std::path::{Path, PathBuf};

use scorchkit_core::{
    sha256_hex, ApplicationDastSchemaIdentity, ApplicationDastSchemaKind, Result, ScorchError,
};
use url::Url;

use super::{path_is_under, ApplicationDastSchemaRequest};

const MAX_SCHEMA_OPERATIONS: usize = 10_000;
const HTTP_METHODS: [&str; 8] =
    ["get", "put", "post", "delete", "options", "head", "patch", "trace"];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SchemaOperation {
    pub route: String,
    pub method: String,
    pub operation_id: Option<String>,
    pub schema_sha256: String,
}

#[derive(Debug, Clone)]
pub struct ValidatedDastSchema {
    pub bytes: Vec<u8>,
    pub identity: ApplicationDastSchemaIdentity,
    pub operations: Vec<SchemaOperation>,
}

pub fn canonical_schema_path(request: &ApplicationDastSchemaRequest) -> Result<PathBuf> {
    let supplied_metadata =
        std::fs::symlink_metadata(&request.path).map_err(|error| ScorchError::InvalidTarget {
            target: request.path.display().to_string(),
            reason: format!("cannot inspect DAST schema: {error}"),
        })?;
    if supplied_metadata.file_type().is_symlink() {
        return Err(ScorchError::InvalidTarget {
            target: request.path.display().to_string(),
            reason: "DAST schema path must not be a symbolic link".to_string(),
        });
    }
    let canonical = request.path.canonicalize().map_err(|error| ScorchError::InvalidTarget {
        target: request.path.display().to_string(),
        reason: format!("cannot canonicalize DAST schema: {error}"),
    })?;
    let metadata = std::fs::symlink_metadata(&canonical)?;
    if !metadata.is_file() {
        return Err(ScorchError::InvalidTarget {
            target: canonical.display().to_string(),
            reason: "DAST schema must resolve to one regular file".to_string(),
        });
    }
    Ok(canonical)
}

pub fn validate_schema(
    request: &ApplicationDastSchemaRequest,
    canonical_path: &Path,
    target: &Url,
    limit: usize,
) -> Result<ValidatedDastSchema> {
    validate_digest(&request.sha256)?;
    let mut file = open_schema_file(canonical_path)?;
    let read_limit = u64::try_from(limit.saturating_add(1)).unwrap_or(u64::MAX);
    let mut bytes = Vec::with_capacity(limit.min(64 * 1024));
    Read::by_ref(&mut file).take(read_limit).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(ScorchError::Config(format!(
            "DAST schema '{}' exceeds the {limit}-byte limit",
            canonical_path.display()
        )));
    }
    let actual = sha256_hex(&bytes);
    if actual != request.sha256.to_ascii_lowercase() {
        return Err(ScorchError::Config(format!(
            "DAST schema '{}' does not match its declared SHA-256",
            canonical_path.display()
        )));
    }

    let (operations, endpoint) = match request.kind {
        ApplicationDastSchemaKind::OpenApi => {
            if request.endpoint.is_some() {
                return Err(ScorchError::Config(
                    "OpenAPI schema must not declare a GraphQL endpoint".to_string(),
                ));
            }
            (
                parse_openapi(&bytes, &actual)?
                    .into_iter()
                    .map(|mut operation| {
                        operation.route = target_scoped_route(target.path(), &operation.route);
                        operation
                    })
                    .collect(),
                None,
            )
        }
        ApplicationDastSchemaKind::GraphQl => {
            let endpoint = request.endpoint.as_deref().ok_or_else(|| {
                ScorchError::Config("GraphQL schema requires an explicit endpoint".to_string())
            })?;
            let endpoint = validate_same_origin_endpoint(target, endpoint)?;
            let operations = parse_graphql(&bytes, endpoint.path(), &actual)?;
            (operations, Some(endpoint.to_string()))
        }
    };
    let source_name = scorchkit_core::observation::redact_text(
        canonical_path.file_name().and_then(|name| name.to_str()).unwrap_or("schema"),
    );
    Ok(ValidatedDastSchema {
        bytes,
        identity: ApplicationDastSchemaIdentity {
            kind: request.kind,
            sha256: actual,
            source_name,
            endpoint,
        },
        operations,
    })
}

fn open_schema_file(canonical_path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(canonical_path)?;
    if !file.metadata()?.is_file() || canonical_path.canonicalize()? != canonical_path {
        return Err(ScorchError::InvalidTarget {
            target: canonical_path.display().to_string(),
            reason: "DAST schema changed after authorization".to_string(),
        });
    }
    Ok(file)
}

fn validate_digest(value: &str) -> Result<()> {
    if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(ScorchError::Config(
            "DAST schema SHA-256 must be exactly 64 hexadecimal characters".to_string(),
        ))
    }
}

fn validate_same_origin_endpoint(target: &Url, endpoint: &str) -> Result<Url> {
    let endpoint = Url::parse(endpoint).map_err(|error| ScorchError::InvalidTarget {
        target: endpoint.to_string(),
        reason: format!("invalid GraphQL endpoint: {error}"),
    })?;
    if endpoint.scheme() != target.scheme()
        || endpoint.host_str() != target.host_str()
        || endpoint.port_or_known_default() != target.port_or_known_default()
        || !path_is_under(target.path(), endpoint.path())
        || endpoint.username() != ""
        || endpoint.password().is_some()
        || endpoint.query().is_some()
        || endpoint.fragment().is_some()
    {
        return Err(ScorchError::InvalidTarget {
            target: endpoint.to_string(),
            reason: "GraphQL endpoint must be credential-free, same-origin, and under the authorized target path"
                .to_string(),
        });
    }
    Ok(endpoint)
}

fn parse_openapi(bytes: &[u8], digest: &str) -> Result<Vec<SchemaOperation>> {
    let yaml: serde_yaml::Value =
        serde_yaml::from_slice(bytes).map_err(|error| ScorchError::ToolOutputParse {
            tool: "openapi-schema".to_string(),
            reason: error.to_string(),
        })?;
    let document = serde_json::to_value(yaml)?;
    let object = document.as_object().ok_or_else(|| ScorchError::ToolOutputParse {
        tool: "openapi-schema".to_string(),
        reason: "schema root must be an object".to_string(),
    })?;
    let supported = object
        .get("openapi")
        .and_then(serde_json::Value::as_str)
        .is_some_and(|value| value.starts_with("3."))
        || object
            .get("swagger")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|value| value.starts_with("2."));
    if !supported {
        return Err(ScorchError::ToolOutputParse {
            tool: "openapi-schema".to_string(),
            reason: "expected Swagger 2.x or OpenAPI 3.x".to_string(),
        });
    }
    reject_external_references(&document)?;
    let paths = object.get("paths").and_then(serde_json::Value::as_object).ok_or_else(|| {
        ScorchError::ToolOutputParse {
            tool: "openapi-schema".to_string(),
            reason: "OpenAPI paths object is missing".to_string(),
        }
    })?;
    let mut operations = Vec::new();
    for (route, item) in paths {
        validate_openapi_route(route)?;
        let item = item.as_object().ok_or_else(|| ScorchError::ToolOutputParse {
            tool: "openapi-schema".to_string(),
            reason: format!("path '{route}' must be an object"),
        })?;
        for method in HTTP_METHODS {
            if let Some(operation) = item.get(method) {
                if !operation.is_object() {
                    return Err(ScorchError::ToolOutputParse {
                        tool: "openapi-schema".to_string(),
                        reason: format!("operation {method} {route} must be an object"),
                    });
                }
                operations.push(SchemaOperation {
                    route: normalized_route(route),
                    method: method.to_ascii_uppercase(),
                    operation_id: operation
                        .get("operationId")
                        .and_then(serde_json::Value::as_str)
                        .map(str::to_string),
                    schema_sha256: digest.to_string(),
                });
                if operations.len() > MAX_SCHEMA_OPERATIONS {
                    return Err(ScorchError::Config(format!(
                        "OpenAPI operation count exceeds {MAX_SCHEMA_OPERATIONS}"
                    )));
                }
            }
        }
    }
    if operations.is_empty() {
        return Err(ScorchError::ToolOutputParse {
            tool: "openapi-schema".to_string(),
            reason: "OpenAPI schema contains no HTTP operations".to_string(),
        });
    }
    operations.sort_by(|left, right| {
        (&left.route, &left.method, &left.operation_id).cmp(&(
            &right.route,
            &right.method,
            &right.operation_id,
        ))
    });
    Ok(operations)
}

fn validate_openapi_route(route: &str) -> Result<()> {
    let unsafe_segment = route.split('/').any(|segment| {
        matches!(
            segment.to_ascii_lowercase().as_str(),
            "." | ".." | "%2e" | "%2e%2e" | ".%2e" | "%2e."
        )
    });
    if !route.starts_with('/')
        || route.starts_with("//")
        || route.contains('?')
        || route.contains('#')
        || route.contains('\\')
        || route.chars().any(char::is_control)
        || unsafe_segment
    {
        return Err(ScorchError::ToolOutputParse {
            tool: "openapi-schema".to_string(),
            reason: format!("OpenAPI path '{route}' is not a safe absolute application route"),
        });
    }
    Ok(())
}

fn reject_external_references(value: &serde_json::Value) -> Result<()> {
    match value {
        serde_json::Value::Object(object) => {
            for (key, value) in object {
                if key == "$ref" {
                    let reference = value.as_str().ok_or_else(|| {
                        ScorchError::Config("OpenAPI $ref must be a string".to_string())
                    })?;
                    if !reference.starts_with('#') {
                        return Err(ScorchError::Config(format!(
                            "OpenAPI external reference '{reference}' is not allowed"
                        )));
                    }
                }
                reject_external_references(value)?;
            }
        }
        serde_json::Value::Array(values) => {
            for value in values {
                reject_external_references(value)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn parse_graphql(bytes: &[u8], endpoint: &str, digest: &str) -> Result<Vec<SchemaOperation>> {
    let text = std::str::from_utf8(bytes).map_err(|error| ScorchError::ToolOutputParse {
        tool: "graphql-schema".to_string(),
        reason: error.to_string(),
    })?;
    if text.lines().any(graphql_line_is_import) {
        return Err(ScorchError::Config("GraphQL schema imports are not allowed".to_string()));
    }
    let document = graphql_parser::parse_schema::<String>(text).map_err(|error| {
        ScorchError::ToolOutputParse {
            tool: "graphql-schema".to_string(),
            reason: format!("invalid GraphQL SDL: {error}"),
        }
    })?;
    let mut query_type = "Query".to_string();
    let mut mutation_type = "Mutation".to_string();
    for definition in &document.definitions {
        if let graphql_parser::schema::Definition::SchemaDefinition(schema) = definition {
            if let Some(query) = &schema.query {
                query_type.clone_from(query);
            }
            if let Some(mutation) = &schema.mutation {
                mutation_type.clone_from(mutation);
            }
        }
    }
    let mut fields = BTreeSet::new();
    for definition in document.definitions {
        if let graphql_parser::schema::Definition::TypeDefinition(
            graphql_parser::schema::TypeDefinition::Object(object),
        ) = definition
        {
            let operation = if object.name == query_type {
                Some("query")
            } else if object.name == mutation_type {
                Some("mutation")
            } else {
                None
            };
            if let Some(operation) = operation {
                for field in object.fields {
                    fields.insert((operation.to_string(), field.name));
                }
            }
        }
    }
    if fields.is_empty() {
        return Err(ScorchError::ToolOutputParse {
            tool: "graphql-schema".to_string(),
            reason: "GraphQL schema contains no query or mutation root fields".to_string(),
        });
    }
    if fields.len() > MAX_SCHEMA_OPERATIONS {
        return Err(ScorchError::Config(format!(
            "GraphQL operation count exceeds {MAX_SCHEMA_OPERATIONS}"
        )));
    }
    Ok(fields
        .into_iter()
        .map(|(operation, field)| SchemaOperation {
            route: normalized_route(endpoint),
            method: "POST".to_string(),
            operation_id: Some(format!("graphql:{operation}:{field}")),
            schema_sha256: digest.to_string(),
        })
        .collect())
}

fn graphql_line_is_import(line: &str) -> bool {
    line.trim_start_matches(['\u{feff}', ' ', '\t']).strip_prefix('#').is_some_and(|comment| {
        comment
            .trim_start()
            .split_ascii_whitespace()
            .next()
            .is_some_and(|word| word.eq_ignore_ascii_case("import"))
    })
}

fn normalized_route(route: &str) -> String {
    let route = route.trim();
    if route.starts_with('/') {
        route.to_string()
    } else {
        format!("/{route}")
    }
}

fn target_scoped_route(target_path: &str, schema_route: &str) -> String {
    let base = target_path.trim_end_matches('/');
    let route = schema_route.trim_start_matches('/');
    match (base.is_empty(), route.is_empty()) {
        (true, true) => "/".to_string(),
        (true, false) => format!("/{route}"),
        (false, true) => format!("{base}/"),
        (false, false) => format!("{base}/{route}"),
    }
}
