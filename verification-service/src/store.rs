//! Where the sealed headshot lives: ONE ciphertext per account, nothing else.
//!
//! The service never sees a headshot in the clear after the check: the browser seals it to a key derived from the
//! owner's own account key (hmmly-keys, label `headshot/v1`), so what is stored here can only be opened by the
//! owner. The collection is in its OWN database (`VERIFICATION_MONGO_URI`), apart from the account data, so it can
//! be moved to a better protected database by changing one variable. When an account is deleted its wrapped key
//! goes with it, which makes any ciphertext left behind permanently unreadable.

use std::{collections::HashMap, sync::Mutex};

use mongodb::{
    bson::{doc, spec::BinarySubtype, Binary, DateTime},
    Collection,
};

#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Headshot {
    pub sealed: Vec<u8>,
    pub created_ms: i64,
}

pub enum Store {
    Mongo(Collection<mongodb::bson::Document>),
    /// Tests, and nothing else.
    #[allow(dead_code)]
    Memory(Mutex<HashMap<String, Headshot>>),
}

const COLLECTION: &str = "headshots";

impl Store {
    pub async fn mongo(uri: &str, db_name: &str) -> Result<Self, String> {
        let client = mongodb::Client::with_uri_str(uri).await.map_err(|e| format!("VERIFICATION_MONGO_URI: {e}"))?;
        let coll = client.database(db_name).collection::<mongodb::bson::Document>(COLLECTION);
        // `_id` is the account id: one headshot per account, enforced by the database itself.
        Ok(Self::Mongo(coll))
    }

    #[allow(dead_code)]
    pub fn memory() -> Self {
        Self::Memory(Mutex::new(HashMap::new()))
    }

    /// Store (or replace) the account's sealed headshot.
    pub async fn put(&self, account: &str, sealed: Vec<u8>) -> Result<(), String> {
        let now = DateTime::now();
        match self {
            Self::Mongo(c) => c
                .replace_one(
                    doc! { "_id": account },
                    doc! { "_id": account, "sealed": Binary { subtype: BinarySubtype::Generic, bytes: sealed }, "createdAt": now, "v": 1 },
                )
                .upsert(true)
                .await
                .map(|_| ())
                .map_err(|e| e.to_string()),
            Self::Memory(m) => {
                m.lock().unwrap().insert(account.to_string(), Headshot { sealed, created_ms: now.timestamp_millis() });
                Ok(())
            }
        }
    }

    pub async fn get(&self, account: &str) -> Result<Option<Headshot>, String> {
        match self {
            Self::Mongo(c) => {
                let Some(d) = c.find_one(doc! { "_id": account }).await.map_err(|e| e.to_string())? else { return Ok(None) };
                let sealed = d.get_binary_generic("sealed").map_err(|e| e.to_string())?.clone();
                let created_ms = d.get_datetime("createdAt").map(|t| t.timestamp_millis()).unwrap_or(0);
                Ok(Some(Headshot { sealed, created_ms }))
            }
            Self::Memory(m) => Ok(m.lock().unwrap().get(account).cloned()),
        }
    }

    /// Delete the account's headshot; true if there was one.
    pub async fn delete(&self, account: &str) -> Result<bool, String> {
        match self {
            Self::Mongo(c) => c.delete_one(doc! { "_id": account }).await.map(|r| r.deleted_count > 0).map_err(|e| e.to_string()),
            Self::Memory(m) => Ok(m.lock().unwrap().remove(account).is_some()),
        }
    }
}
