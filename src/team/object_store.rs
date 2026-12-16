//! Cell-local encrypted content-addressed object storage.

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine as _;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use scorchkit_config::{TeamQuotaConfig, TeamRetentionConfig};
use scorchkit_control::{
    ControlTimestampV1, TeamObjectKindV1, TeamObjectViewV1, TEAM_OBJECT_SCHEMA_V1,
};
use scorchkit_core::sha256_hex;
use serde::{Deserialize, Serialize};
use sqlx::{PgPool, Row};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::auth::PreparedCell;
use crate::engine::error::{Result, ScorchError};
use crate::engine::policy::{Capability, EffectClass, Engagement, PolicyTarget};
use crate::engine::scope::ScopeRule;

const MAX_RECOVERED_TEMPORARY_FILES: usize = 10_000;

#[derive(Clone)]
pub struct TeamObjectStore {
    inner: Arc<TeamObjectStoreInner>,
}

struct TeamObjectStoreInner {
    cell_id: String,
    root: PathBuf,
    engagement: Engagement,
    pool: PgPool,
    write_key_id: String,
    keys: BTreeMap<String, Zeroizing<[u8; 32]>>,
    quotas: TeamQuotaConfig,
    retention: TeamRetentionConfig,
}

impl std::fmt::Debug for TeamObjectStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TeamObjectStore")
            .field("cell_id", &self.inner.cell_id)
            .field("root", &self.inner.root)
            .field("write_key_id", &self.inner.write_key_id)
            .field("key_ids", &self.inner.keys.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredEnvelope {
    schema_version: String,
    cell_id: String,
    object_id: String,
    kind: TeamObjectKindV1,
    plaintext_bytes: u64,
    key_id: String,
    created_at: ControlTimestampV1,
    expires_at: ControlTimestampV1,
    nonce: String,
    #[serde(with = "zeroizing_string")]
    ciphertext: Zeroizing<String>,
}

mod zeroizing_string {
    use serde::{Deserialize, Deserializer, Serializer};
    use zeroize::Zeroizing;

    pub fn serialize<S>(value: &Zeroizing<String>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(value)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Zeroizing<String>, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Zeroizing::new)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ObjectAad<'a> {
    schema_version: &'a str,
    cell_id: &'a str,
    object_id: &'a str,
    kind: TeamObjectKindV1,
    plaintext_bytes: u64,
    key_id: &'a str,
    created_at: ControlTimestampV1,
    expires_at: ControlTimestampV1,
}

#[derive(Debug)]
struct ObjectMetadata {
    view: TeamObjectViewV1,
    ciphertext_sha256: String,
    stored_bytes: u64,
}

impl TeamObjectStore {
    pub(super) fn new(cell: &PreparedCell, pool: PgPool) -> Result<Self> {
        authorize_root(&cell.config.engagement, &cell.config.object_root)?;
        let metadata = std::fs::symlink_metadata(&cell.config.object_root).map_err(|error| {
            ScorchError::Config(format!("team object root is unavailable: {error}"))
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(ScorchError::Config(
                "team object root must be a non-symlink directory".to_string(),
            ));
        }
        require_private_root(&metadata)?;
        let root = cell.config.object_root.canonicalize().map_err(|error| {
            ScorchError::Config(format!("team object root cannot be canonicalized: {error}"))
        })?;
        if root != cell.config.object_root {
            return Err(ScorchError::Config(
                "team object root must already be canonical".to_string(),
            ));
        }
        let keys = cell.keys.iter().cloned().collect();
        Ok(Self {
            inner: Arc::new(TeamObjectStoreInner {
                cell_id: cell.config.cell_id.clone(),
                root,
                engagement: cell.config.engagement.clone(),
                pool,
                write_key_id: cell.config.write_key_id.clone(),
                keys,
                quotas: cell.config.quotas.clone(),
                retention: cell.config.retention.clone(),
            }),
        })
    }

    /// Store authenticated ciphertext under its plaintext SHA-256 identity.
    ///
    /// # Errors
    ///
    /// Returns a policy, quota, filesystem, encryption, integrity, or database error.
    pub async fn put(&self, kind: TeamObjectKindV1, plaintext: &[u8]) -> Result<TeamObjectViewV1> {
        self.authorize()?;
        self.cleanup_deletions().await?;
        let plaintext_bytes = u64::try_from(plaintext.len())
            .map_err(|_| ScorchError::Config("team object size is unsupported".to_string()))?;
        if plaintext_bytes == 0 || plaintext_bytes > self.inner.quotas.max_object_bytes {
            return Err(ScorchError::Config(
                "team object exceeds the configured nonzero object budget".to_string(),
            ));
        }
        let object_id = sha256_hex(plaintext);
        let mut transaction = self
            .inner
            .pool
            .begin()
            .await
            .map_err(|error| database_error("begin object write", &error))?;
        sqlx::query("LOCK TABLE team_objects IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *transaction)
            .await
            .map_err(|error| database_error("lock object inventory", &error))?;
        if let Some(existing) = load_metadata_from(&mut *transaction, &object_id).await? {
            if existing.view.kind != kind || existing.view.plaintext_bytes != plaintext_bytes {
                return Err(ScorchError::Config(
                    "team object identity conflicts with immutable metadata".to_string(),
                ));
            }
            transaction
                .commit()
                .await
                .map_err(|error| database_error("commit object lookup", &error))?;
            self.read_authenticated(&object_id, &existing)?;
            return Ok(existing.view);
        }
        let (count, bytes): (i64, i64) = sqlx::query_as(
            "SELECT count(*)::bigint, coalesce(sum(plaintext_bytes), 0)::bigint FROM team_objects",
        )
        .fetch_one(&mut *transaction)
        .await
        .map_err(|error| database_error("measure object inventory", &error))?;
        let next_count = u64::try_from(count).unwrap_or(u64::MAX).saturating_add(1);
        let next_bytes = u64::try_from(bytes).unwrap_or(u64::MAX).saturating_add(plaintext_bytes);
        if next_count > self.inner.quotas.max_objects
            || next_bytes > self.inner.quotas.max_storage_bytes
        {
            return Err(ScorchError::Config(
                "team object inventory capacity is exhausted".to_string(),
            ));
        }

        let (db_created_at, db_expires_at) = object_retention_times(
            time::OffsetDateTime::now_utc(),
            self.inner.retention.object_days,
        )?;
        let created_at = object_timestamp(db_created_at)?;
        let expires_at = object_timestamp(db_expires_at)?;
        let envelope = self.encrypt(
            &object_id,
            kind,
            plaintext,
            &self.inner.write_key_id,
            created_at,
            expires_at,
        )?;
        let stored = serde_json::to_vec(&envelope)?;
        let ciphertext_sha256 = sha256_hex(&stored);
        let stored_bytes = u64::try_from(stored.len())
            .map_err(|_| ScorchError::Config("team stored object size is unsupported".into()))?;
        self.remove_untracked_versions(&object_id)?;
        self.write_new(&object_id, &ciphertext_sha256, &stored)?;
        let inserted = sqlx::query(
            "INSERT INTO team_objects (object_id, kind, plaintext_bytes, ciphertext_sha256, \
             stored_bytes, key_id, created_at, expires_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(&object_id)
        .bind(kind_name(kind))
        .bind(i64::try_from(plaintext_bytes).unwrap_or(i64::MAX))
        .bind(&ciphertext_sha256)
        .bind(i64::try_from(stored_bytes).unwrap_or(i64::MAX))
        .bind(&self.inner.write_key_id)
        .bind(db_created_at)
        .bind(db_expires_at)
        .execute(&mut *transaction)
        .await;
        if let Err(error) = inserted {
            let _ = self.remove_version(&object_id, &ciphertext_sha256);
            return Err(database_error("record object metadata", &error));
        }
        if let Err(error) = transaction.commit().await {
            // A commit error has an ambiguous server-side outcome. Preserve the immutable
            // version so either outcome stays recoverable; a retry reconciles untracked versions.
            return Err(database_error("commit object metadata", &error));
        }
        Ok(TeamObjectViewV1 {
            object_id,
            kind,
            plaintext_bytes,
            key_id: self.inner.write_key_id.clone(),
            created_at,
            expires_at,
        })
    }

    /// Authenticate and decrypt one non-expired exact object.
    ///
    /// # Errors
    ///
    /// Returns an error when authorization, metadata, ciphertext, key, expiry, or digest checks
    /// fail.
    pub async fn read(&self, object_id: &str) -> Result<(TeamObjectViewV1, Zeroizing<Vec<u8>>)> {
        self.authorize()?;
        validate_object_id(object_id)?;
        let metadata = load_metadata(&self.inner.pool, object_id)
            .await?
            .ok_or_else(|| ScorchError::Config("team object was not found".to_string()))?;
        let plaintext = self.read_authenticated(object_id, &metadata)?;
        Ok((metadata.view, plaintext))
    }

    fn read_authenticated(
        &self,
        object_id: &str,
        metadata: &ObjectMetadata,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if metadata.view.expires_at <= object_timestamp(time::OffsetDateTime::now_utc())? {
            return Err(ScorchError::Config("team object is expired".to_string()));
        }
        let stored =
            self.read_stored(object_id, &metadata.ciphertext_sha256, metadata.stored_bytes)?;
        if sha256_hex(&stored) != metadata.ciphertext_sha256 {
            return Err(integrity_error());
        }
        let envelope: StoredEnvelope =
            serde_json::from_slice(&stored).map_err(|_| integrity_error())?;
        verify_envelope(&self.inner.cell_id, &metadata.view, &envelope)?;
        let plaintext = self.decrypt(&envelope)?;
        if sha256_hex(&plaintext) != object_id
            || u64::try_from(plaintext.len()).ok() != Some(metadata.view.plaintext_bytes)
        {
            return Err(integrity_error());
        }
        Ok(plaintext)
    }

    /// Re-encrypt one object with the configured write key without changing its identity.
    ///
    /// # Errors
    ///
    /// Returns an authorization, integrity, encryption, filesystem, or database error.
    pub async fn rotate(&self, object_id: &str) -> Result<TeamObjectViewV1> {
        self.authorize()?;
        validate_object_id(object_id)?;
        self.cleanup_deletions().await?;
        let mut transaction = self
            .inner
            .pool
            .begin()
            .await
            .map_err(|error| database_error("begin object rotation", &error))?;
        sqlx::query("LOCK TABLE team_objects IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *transaction)
            .await
            .map_err(|error| database_error("lock object inventory", &error))?;
        let metadata = load_metadata_from(&mut *transaction, object_id)
            .await?
            .ok_or_else(|| ScorchError::Config("team object was not found".to_string()))?;
        let plaintext = self.read_authenticated(object_id, &metadata)?;
        let mut view = metadata.view.clone();
        if view.key_id == self.inner.write_key_id {
            transaction
                .commit()
                .await
                .map_err(|error| database_error("commit object rotation lookup", &error))?;
            return Ok(view);
        }
        let envelope = self.encrypt(
            object_id,
            view.kind,
            &plaintext,
            &self.inner.write_key_id,
            view.created_at,
            view.expires_at,
        )?;
        let stored = serde_json::to_vec(&envelope)?;
        let ciphertext_sha256 = sha256_hex(&stored);
        let stored_bytes = u64::try_from(stored.len())
            .map_err(|_| ScorchError::Config("team stored object size is unsupported".into()))?;
        self.write_new(object_id, &ciphertext_sha256, &stored)?;
        let queued = sqlx::query(
            "INSERT INTO team_object_deletions (object_id, ciphertext_sha256) VALUES ($1, $2) \
             ON CONFLICT DO NOTHING",
        )
        .bind(object_id)
        .bind(&metadata.ciphertext_sha256)
        .execute(&mut *transaction)
        .await;
        if let Err(error) = queued {
            let _ = self.remove_version(object_id, &ciphertext_sha256);
            return Err(database_error("queue retired object version", &error));
        }
        let updated = sqlx::query(
            "UPDATE team_objects SET key_id = $2, ciphertext_sha256 = $3, stored_bytes = $4 \
             WHERE object_id = $1 AND ciphertext_sha256 = $5",
        )
        .bind(object_id)
        .bind(&self.inner.write_key_id)
        .bind(&ciphertext_sha256)
        .bind(i64::try_from(stored_bytes).unwrap_or(i64::MAX))
        .bind(&metadata.ciphertext_sha256)
        .execute(&mut *transaction)
        .await;
        match updated {
            Ok(result) if result.rows_affected() == 1 => {}
            Ok(_) => {
                let _ = self.remove_version(object_id, &ciphertext_sha256);
                return Err(integrity_error());
            }
            Err(error) => {
                let _ = self.remove_version(object_id, &ciphertext_sha256);
                return Err(database_error("record object rotation", &error));
            }
        }
        if let Err(error) = transaction.commit().await {
            // Both immutable versions remain valid across an ambiguous commit outcome.
            return Err(database_error("commit object rotation", &error));
        }
        self.cleanup_deletions().await?;
        view.key_id.clone_from(&self.inner.write_key_id);
        Ok(view)
    }

    /// Delete expired ciphertext and metadata under the configured mandatory retention policy.
    ///
    /// # Errors
    ///
    /// Returns an authorization, filesystem, integrity, or database error.
    pub async fn apply_retention(&self, now: ControlTimestampV1) -> Result<u64> {
        self.authorize()?;
        let now = crate::storage::postgres_timestamp_from_parts(now.unix_parts())?;
        self.cleanup_deletions().await?;
        let mut transaction = self
            .inner
            .pool
            .begin()
            .await
            .map_err(|error| database_error("begin object retention", &error))?;
        sqlx::query("LOCK TABLE team_objects IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *transaction)
            .await
            .map_err(|error| database_error("lock object inventory", &error))?;
        let rows = sqlx::query("SELECT object_id, ciphertext_sha256 FROM team_objects WHERE expires_at <= $1 ORDER BY object_id LIMIT 1000")
            .bind(now)
            .fetch_all(&mut *transaction)
            .await
            .map_err(|error| database_error("load expired objects", &error))?;
        let mut removed = 0_u64;
        for row in rows {
            let object_id: String = row.get("object_id");
            let ciphertext_sha256: String = row.get("ciphertext_sha256");
            sqlx::query(
                "INSERT INTO team_object_deletions (object_id, ciphertext_sha256) \
                 VALUES ($1, $2) ON CONFLICT DO NOTHING",
            )
            .bind(&object_id)
            .bind(&ciphertext_sha256)
            .execute(&mut *transaction)
            .await
            .map_err(|error| database_error("queue expired object deletion", &error))?;
            let result =
                sqlx::query("DELETE FROM team_objects WHERE object_id = $1 AND expires_at <= $2")
                    .bind(&object_id)
                    .bind(now)
                    .execute(&mut *transaction)
                    .await
                    .map_err(|error| database_error("remove expired object metadata", &error))?;
            removed = removed.saturating_add(result.rows_affected());
        }
        transaction
            .commit()
            .await
            .map_err(|error| database_error("commit object retention", &error))?;
        self.cleanup_deletions().await?;
        Ok(removed)
    }

    pub(super) async fn recover_pending_deletions(&self) -> Result<()> {
        self.authorize()?;
        self.recover_temporary_files()?;
        let maximum = self
            .inner
            .quotas
            .max_objects
            .saturating_mul(u64::try_from(self.inner.keys.len()).unwrap_or(u64::MAX));
        let pending: i64 = sqlx::query_scalar("SELECT count(*)::bigint FROM team_object_deletions")
            .fetch_one(&self.inner.pool)
            .await
            .map_err(|error| database_error("measure pending object deletions", &error))?;
        if recovery_inventory_exceeds(u64::try_from(pending).unwrap_or(u64::MAX), maximum) {
            return Err(ScorchError::Config(
                "team pending object deletion inventory exceeds its recovery bound".into(),
            ));
        }
        let mut processed = 0_u64;
        loop {
            let batch = u64::try_from(self.cleanup_deletions().await?).unwrap_or(u64::MAX);
            processed = processed.saturating_add(batch);
            if deletion_batch_complete(batch) {
                return Ok(());
            }
            if recovery_inventory_exceeds(processed, maximum) {
                return Err(ScorchError::Config(
                    "team pending object deletion inventory exceeds its recovery bound".into(),
                ));
            }
        }
    }

    async fn cleanup_deletions(&self) -> Result<usize> {
        let rows = sqlx::query(
            "SELECT object_id, ciphertext_sha256 FROM team_object_deletions \
             ORDER BY queued_at, object_id, ciphertext_sha256 LIMIT 1000",
        )
        .fetch_all(&self.inner.pool)
        .await
        .map_err(|error| database_error("load pending object deletions", &error))?;
        let count = rows.len();
        for row in rows {
            let object_id: String = row.get("object_id");
            let ciphertext_sha256: String = row.get("ciphertext_sha256");
            let still_active: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM team_objects \
                 WHERE object_id = $1 AND ciphertext_sha256 = $2)",
            )
            .bind(&object_id)
            .bind(&ciphertext_sha256)
            .fetch_one(&self.inner.pool)
            .await
            .map_err(|error| database_error("verify pending object deletion", &error))?;
            if still_active {
                return Err(integrity_error());
            }
            self.remove_version(&object_id, &ciphertext_sha256)?;
            sqlx::query(
                "DELETE FROM team_object_deletions \
                 WHERE object_id = $1 AND ciphertext_sha256 = $2",
            )
            .bind(&object_id)
            .bind(&ciphertext_sha256)
            .execute(&self.inner.pool)
            .await
            .map_err(|error| database_error("complete pending object deletion", &error))?;
        }
        Ok(count)
    }

    fn recover_temporary_files(&self) -> Result<()> {
        let mut temporary_files = Vec::new();
        for entry in std::fs::read_dir(&self.inner.root)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(identity) =
                name.strip_prefix('.').and_then(|value| value.strip_suffix(".tmp"))
            else {
                continue;
            };
            let Some((object_id, nonce)) = identity.split_once('.') else {
                continue;
            };
            if validate_object_id(object_id).is_err() || Uuid::parse_str(nonce).is_err() {
                continue;
            }
            temporary_files.push(entry.path());
            if temporary_inventory_exceeds(temporary_files.len()) {
                return Err(ScorchError::Config(
                    "team temporary object inventory exceeds its recovery bound".into(),
                ));
            }
        }
        for path in temporary_files {
            let metadata = std::fs::symlink_metadata(&path)?;
            if metadata.file_type().is_symlink()
                || !metadata.is_file()
                || path.canonicalize()? != path
                || !path.starts_with(&self.inner.root)
            {
                return Err(integrity_error());
            }
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    fn authorize(&self) -> Result<()> {
        let metadata = std::fs::symlink_metadata(&self.inner.root)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(ScorchError::Config("team object root identity changed".to_string()));
        }
        require_private_root(&metadata)?;
        if self.inner.root.canonicalize()? != self.inner.root {
            return Err(ScorchError::Config("team object root identity changed".to_string()));
        }
        authorize_root(&self.inner.engagement, &self.inner.root)
    }

    fn encrypt(
        &self,
        object_id: &str,
        kind: TeamObjectKindV1,
        plaintext: &[u8],
        key_id: &str,
        created_at: ControlTimestampV1,
        expires_at: ControlTimestampV1,
    ) -> Result<StoredEnvelope> {
        let key = self.inner.keys.get(key_id).ok_or_else(|| {
            ScorchError::Config("team object write key is unavailable".to_string())
        })?;
        let mut nonce_bytes = [0_u8; NONCE_LEN];
        SystemRandom::new()
            .fill(&mut nonce_bytes)
            .map_err(|_| ScorchError::Config("team object nonce generation failed".into()))?;
        let aad = ObjectAad {
            schema_version: TEAM_OBJECT_SCHEMA_V1,
            cell_id: &self.inner.cell_id,
            object_id,
            kind,
            plaintext_bytes: u64::try_from(plaintext.len()).unwrap_or(u64::MAX),
            key_id,
            created_at,
            expires_at,
        };
        let aad = serde_json::to_vec(&aad)?;
        let mut ciphertext = Zeroizing::new(plaintext.to_vec());
        less_safe_key(key)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(aad),
                &mut *ciphertext,
            )
            .map_err(|_| ScorchError::Config("team object encryption failed".into()))?;
        Ok(StoredEnvelope {
            schema_version: TEAM_OBJECT_SCHEMA_V1.into(),
            cell_id: self.inner.cell_id.clone(),
            object_id: object_id.into(),
            kind,
            plaintext_bytes: u64::try_from(plaintext.len()).unwrap_or(u64::MAX),
            key_id: key_id.into(),
            created_at,
            expires_at,
            nonce: base64::engine::general_purpose::STANDARD.encode(nonce_bytes),
            ciphertext: Zeroizing::new(
                base64::engine::general_purpose::STANDARD.encode(ciphertext.as_slice()),
            ),
        })
    }

    fn decrypt(&self, envelope: &StoredEnvelope) -> Result<Zeroizing<Vec<u8>>> {
        let key = self.inner.keys.get(&envelope.key_id).ok_or_else(integrity_error)?;
        let nonce: [u8; NONCE_LEN] = base64::engine::general_purpose::STANDARD
            .decode(&envelope.nonce)
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(integrity_error)?;
        let mut ciphertext = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(&envelope.ciphertext)
                .map_err(|_| integrity_error())?,
        );
        let aad = serde_json::to_vec(&ObjectAad {
            schema_version: &envelope.schema_version,
            cell_id: &envelope.cell_id,
            object_id: &envelope.object_id,
            kind: envelope.kind,
            plaintext_bytes: envelope.plaintext_bytes,
            key_id: &envelope.key_id,
            created_at: envelope.created_at,
            expires_at: envelope.expires_at,
        })?;
        let plaintext = less_safe_key(key)?
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                ciphertext.as_mut_slice(),
            )
            .map_err(|_| integrity_error())?;
        let length = plaintext.len();
        ciphertext.truncate(length);
        Ok(ciphertext)
    }

    fn write_new(&self, object_id: &str, ciphertext_sha256: &str, bytes: &[u8]) -> Result<()> {
        let destination = self.object_path(object_id, ciphertext_sha256, true)?;
        let temporary = self.inner.root.join(format!(".{object_id}.{}.tmp", Uuid::new_v4()));
        write_private_new(&temporary, bytes)?;
        match std::fs::hard_link(&temporary, &destination) {
            Ok(()) => {
                std::fs::remove_file(temporary)?;
                Ok(())
            }
            Err(error) => {
                let _ = std::fs::remove_file(temporary);
                Err(ScorchError::Io(error))
            }
        }
    }

    fn read_stored(
        &self,
        object_id: &str,
        ciphertext_sha256: &str,
        stored_bytes: u64,
    ) -> Result<Vec<u8>> {
        let maximum_stored =
            self.inner.quotas.max_object_bytes.saturating_mul(2).saturating_add(16_384);
        if stored_bytes == 0 || stored_bytes > maximum_stored {
            return Err(integrity_error());
        }
        let path = self.object_path(object_id, ciphertext_sha256, false)?;
        let metadata = std::fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || metadata.len() != stored_bytes
        {
            return Err(integrity_error());
        }
        let canonical = path.canonicalize()?;
        if canonical != path || !canonical.starts_with(&self.inner.root) {
            return Err(integrity_error());
        }
        let limit = usize::try_from(stored_bytes).map_err(|_| integrity_error())?;
        let mut file = open_no_follow(&canonical)?;
        let mut bytes = Vec::with_capacity(limit.min(64 * 1024));
        Read::by_ref(&mut file)
            .take(u64::try_from(limit.saturating_add(1)).unwrap_or(u64::MAX))
            .read_to_end(&mut bytes)?;
        if bytes.len() != limit {
            return Err(integrity_error());
        }
        Ok(bytes)
    }

    fn object_path(
        &self,
        object_id: &str,
        ciphertext_sha256: &str,
        create_shard: bool,
    ) -> Result<PathBuf> {
        validate_object_id(object_id)?;
        validate_object_id(ciphertext_sha256)?;
        let shard = self.inner.root.join(&object_id[..2]);
        if create_shard && !shard.exists() {
            create_private_directory(&shard)?;
        }
        let metadata = std::fs::symlink_metadata(&shard).map_err(|_| integrity_error())?;
        if metadata.file_type().is_symlink()
            || !metadata.is_dir()
            || shard.canonicalize()? != shard
            || !shard.starts_with(&self.inner.root)
        {
            return Err(integrity_error());
        }
        Ok(shard.join(format!("{object_id}.{ciphertext_sha256}.object")))
    }

    fn remove_version(&self, object_id: &str, ciphertext_sha256: &str) -> Result<()> {
        validate_object_id(object_id)?;
        validate_object_id(ciphertext_sha256)?;
        let shard = self.inner.root.join(&object_id[..2]);
        let shard_metadata = match std::fs::symlink_metadata(&shard) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(ScorchError::Io(error)),
        };
        if shard_metadata.file_type().is_symlink()
            || !shard_metadata.is_dir()
            || shard.canonicalize()? != shard
            || !shard.starts_with(&self.inner.root)
        {
            return Err(integrity_error());
        }
        let path = shard.join(format!("{object_id}.{ciphertext_sha256}.object"));
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(ScorchError::Io(error)),
        };
        if metadata.file_type().is_symlink()
            || !metadata.is_file()
            || path.canonicalize()? != path
            || !path.starts_with(&self.inner.root)
        {
            return Err(integrity_error());
        }
        std::fs::remove_file(path).map_err(ScorchError::Io)
    }

    fn remove_untracked_versions(&self, object_id: &str) -> Result<()> {
        validate_object_id(object_id)?;
        let shard = self.inner.root.join(&object_id[..2]);
        let entries = match std::fs::read_dir(&shard) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(ScorchError::Io(error)),
        };
        let prefix = format!("{object_id}.");
        for entry in entries {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(digest) =
                name.strip_prefix(&prefix).and_then(|value| value.strip_suffix(".object"))
            else {
                continue;
            };
            validate_object_id(digest)?;
            self.remove_version(object_id, digest)?;
        }
        Ok(())
    }
}

const fn recovery_inventory_exceeds(observed: u64, maximum: u64) -> bool {
    observed > maximum
}

const fn deletion_batch_complete(batch: u64) -> bool {
    batch < 1_000
}

const fn temporary_inventory_exceeds(observed: usize) -> bool {
    observed > MAX_RECOVERED_TEMPORARY_FILES
}

fn authorize_root(engagement: &Engagement, root: &Path) -> Result<()> {
    let target = PolicyTarget::Code(root.to_path_buf());
    engagement
        .authorize(target, Capability::LocalState, EffectClass::Passive)
        .require()
        .map_err(ScorchError::from)?;
    let exact = ScopeRule::path_prefix(root)?;
    if !engagement.policy.allowed_scope.contains(&exact) {
        return Err(ScorchError::Config(
            "team object root requires an exact local-state scope grant".to_string(),
        ));
    }
    Ok(())
}

fn less_safe_key(key: &[u8; 32]) -> Result<LessSafeKey> {
    UnboundKey::new(&AES_256_GCM, key)
        .map(LessSafeKey::new)
        .map_err(|_| ScorchError::Config("team object encryption key is invalid".to_string()))
}

async fn load_metadata(pool: &PgPool, object_id: &str) -> Result<Option<ObjectMetadata>> {
    let mut connection = pool
        .acquire()
        .await
        .map_err(|error| database_error("acquire object metadata connection", &error))?;
    load_metadata_from(&mut *connection, object_id).await
}

async fn load_metadata_from<'e, E>(executor: E, object_id: &str) -> Result<Option<ObjectMetadata>>
where
    E: sqlx::Executor<'e, Database = sqlx::Postgres>,
{
    let row = sqlx::query(
        "SELECT object_id, kind, plaintext_bytes, ciphertext_sha256, stored_bytes, key_id, \
         created_at, expires_at FROM team_objects WHERE object_id = $1",
    )
    .bind(object_id)
    .fetch_optional(executor)
    .await
    .map_err(|error| database_error("load object metadata", &error))?;
    row.map(|row| {
        let kind: String = row.get("kind");
        let plaintext_bytes: i64 = row.get("plaintext_bytes");
        let stored_bytes: i64 = row.get("stored_bytes");
        Ok(ObjectMetadata {
            view: TeamObjectViewV1 {
                object_id: row.get("object_id"),
                kind: parse_kind(&kind)?,
                plaintext_bytes: u64::try_from(plaintext_bytes).map_err(|_| integrity_error())?,
                key_id: row.get("key_id"),
                created_at: object_timestamp(
                    row.try_get("created_at").map_err(|_| integrity_error())?,
                )?,
                expires_at: object_timestamp(
                    row.try_get("expires_at").map_err(|_| integrity_error())?,
                )?,
            },
            ciphertext_sha256: row.get("ciphertext_sha256"),
            stored_bytes: u64::try_from(stored_bytes).map_err(|_| integrity_error())?,
        })
    })
    .transpose()
}

fn verify_envelope(
    cell_id: &str,
    view: &TeamObjectViewV1,
    envelope: &StoredEnvelope,
) -> Result<()> {
    if envelope.schema_version != TEAM_OBJECT_SCHEMA_V1
        || envelope.cell_id != cell_id
        || envelope.object_id != view.object_id
        || envelope.kind != view.kind
        || envelope.plaintext_bytes != view.plaintext_bytes
        || envelope.key_id != view.key_id
        || envelope.created_at != view.created_at
        || envelope.expires_at != view.expires_at
    {
        return Err(integrity_error());
    }
    Ok(())
}

const fn kind_name(kind: TeamObjectKindV1) -> &'static str {
    match kind {
        TeamObjectKindV1::Evidence => "evidence",
        TeamObjectKindV1::Report => "report",
        TeamObjectKindV1::ExtensionArtifact => "extension_artifact",
    }
}

fn parse_kind(value: &str) -> Result<TeamObjectKindV1> {
    match value {
        "evidence" => Ok(TeamObjectKindV1::Evidence),
        "report" => Ok(TeamObjectKindV1::Report),
        "extension_artifact" => Ok(TeamObjectKindV1::ExtensionArtifact),
        _ => Err(integrity_error()),
    }
}

fn validate_object_id(object_id: &str) -> Result<()> {
    if object_id.len() != 64
        || object_id.bytes().any(|byte| !byte.is_ascii_hexdigit() || byte.is_ascii_uppercase())
    {
        return Err(ScorchError::Config("team object identity is invalid".to_string()));
    }
    Ok(())
}

fn object_timestamp(value: time::OffsetDateTime) -> Result<ControlTimestampV1> {
    ControlTimestampV1::try_from(value).map_err(|_| integrity_error())
}

fn object_retention_times(
    now: time::OffsetDateTime,
    days: u32,
) -> Result<(time::OffsetDateTime, time::OffsetDateTime)> {
    // Both the encrypted envelope and its database index use the same complete microsecond.
    let created = now.replace_microsecond(now.microsecond()).map_err(|_| integrity_error())?;
    let expires =
        created.checked_add(time::Duration::days(i64::from(days))).ok_or_else(integrity_error)?;
    Ok((created, expires))
}

#[cfg(unix)]
// JUSTIFICATION: The octal mask directly expresses the security invariant that group and other
// permission bits are absent; a trailing-zero count would hide that filesystem meaning.
#[allow(clippy::verbose_bit_mask)]
fn require_private_root(metadata: &std::fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    if metadata.mode() & 0o077 == 0 {
        Ok(())
    } else {
        Err(ScorchError::Config(
            "team object root must not grant group or other permissions".to_string(),
        ))
    }
}

#[cfg(windows)]
fn require_private_root(_metadata: &std::fs::Metadata) -> Result<()> {
    Ok(())
}

fn create_private_directory(path: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).map_err(ScorchError::Io)
}

fn write_private_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn open_no_follow(path: &Path) -> Result<File> {
    #[cfg(target_os = "linux")]
    {
        use rustix::fs::{Mode, OFlags, ResolveFlags};
        let descriptor = rustix::fs::openat2(
            rustix::fs::ABS,
            path,
            OFlags::RDONLY.union(OFlags::CLOEXEC).union(OFlags::NOFOLLOW),
            Mode::empty(),
            ResolveFlags::NO_SYMLINKS.union(ResolveFlags::NO_MAGICLINKS),
        )
        .map_err(|error| std::io::Error::from_raw_os_error(error.raw_os_error()))?;
        Ok(File::from(descriptor))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let mut options = OpenOptions::new();
        options.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOFOLLOW);
        }
        Ok(options.open(path)?)
    }
}

fn database_error(label: &str, error: &sqlx::Error) -> ScorchError {
    ScorchError::Database(format!("team {label}: {error}"))
}

fn integrity_error() -> ScorchError {
    ScorchError::Config("team object integrity validation failed".to_string())
}
impl TeamObjectStore {
    pub(super) fn permits_review(&self, capability: Capability, effect: EffectClass) -> bool {
        self.inner
            .engagement
            .authorize(PolicyTarget::Code(self.inner.root.clone()), capability, effect)
            .require()
            .is_ok()
    }

    pub(super) fn event_limit(&self) -> usize {
        self.inner.quotas.max_journal_events.min(128)
    }

    pub(super) fn review_limit(&self) -> u64 {
        self.inner.quotas.max_objects
    }
}
impl TeamObjectStore {
    // A prefixed identity in authenticated data separates SQL review records
    // from file-backed objects, whose IDs are always bare 64-digit hex.
    pub(super) fn seal_review(
        &self,
        document: &[u8],
        at: ControlTimestampV1,
        expires: ControlTimestampV1,
    ) -> Result<Vec<u8>> {
        if document.len() > self.inner.quotas.max_event_bytes {
            return Err(ScorchError::Config("review exceeds configured event budget".into()));
        }
        let envelope = self.encrypt(
            &format!("review:{}", sha256_hex(document)),
            TeamObjectKindV1::Report,
            document,
            &self.inner.write_key_id,
            at,
            expires,
        )?;
        Ok(serde_json::to_vec(&envelope)?)
    }

    pub(super) fn unseal_review(&self, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let envelope: StoredEnvelope = serde_json::from_slice(bytes)?;
        if envelope.schema_version != TEAM_OBJECT_SCHEMA_V1
            || envelope.cell_id != self.inner.cell_id
            || envelope.expires_at <= ControlTimestampV1::now()
            || envelope.kind != TeamObjectKindV1::Report
            || serde_json::to_vec(&envelope)? != bytes
        {
            return Err(integrity_error());
        }
        let document = self.decrypt(&envelope)?;
        if envelope.object_id != format!("review:{}", sha256_hex(&document))
            || u64::try_from(document.len()).ok() != Some(envelope.plaintext_bytes)
        {
            return Err(integrity_error());
        }
        Ok(document)
    }
}
