use std::collections::HashMap;

use serde::Deserialize;

/// A parsed Lexicon schema document.
#[derive(Debug, Clone, Deserialize)]
pub struct Schema {
    /// Lexicon version (currently always 1).
    pub lexicon: u32,
    /// Fully qualified NSID (e.g., "app.bsky.feed.post").
    pub id: String,
    /// Schema revision number, if specified.
    #[serde(default)]
    pub revision: Option<u32>,
    /// Human-readable description of this schema.
    #[serde(default)]
    pub description: Option<String>,
    /// Named definitions. The "main" key holds the primary definition.
    pub defs: HashMap<String, Def>,
}

/// A single named definition within a schema.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type")]
#[allow(clippy::enum_variant_names, clippy::large_enum_variant)]
pub enum Def {
    #[serde(rename = "record")]
    Record(RecordDef),
    #[serde(rename = "query")]
    Query(QueryDef),
    #[serde(rename = "procedure")]
    Procedure(ProcedureDef),
    #[serde(rename = "subscription")]
    Subscription(SubscriptionDef),
    #[serde(rename = "object")]
    Object(ObjectDef),
    #[serde(rename = "token")]
    Token(TokenDef),
    #[serde(rename = "string")]
    StringDef(StringTypeDef),
    #[serde(rename = "boolean")]
    BooleanDef(BooleanTypeDef),
    #[serde(rename = "integer")]
    IntegerDef(IntegerTypeDef),
    #[serde(rename = "bytes")]
    BytesDef(BytesTypeDef),
    #[serde(rename = "array")]
    ArrayDef(ArrayTypeDef),
    #[serde(rename = "space")]
    Space(SpaceDef),
    #[serde(rename = "permission-set")]
    PermissionSet(PermissionSetDef),
    /// A definition type not yet modelled (e.g. future lexicon extensions).
    #[serde(other)]
    Unknown,
}

/// A space type declaration (`"type": "space"`, primary `defs.main` only).
#[derive(Debug, Clone, Deserialize)]
pub struct SpaceDef {
    /// Human-readable description of this space type.
    #[serde(default)]
    pub description: Option<String>,
    /// Recommended space key type (e.g., `"tid"`, `"any"`, `"literal:self"`).
    #[serde(default)]
    pub key: Option<String>,
    /// Human-readable display title (1..=64 chars when present).
    #[serde(default)]
    pub title: Option<String>,
    /// Localized titles keyed by BCP 47 language tag.
    #[serde(default, rename = "title:lang")]
    pub title_lang: Option<HashMap<String, String>>,
    /// Recommended record collection NSIDs for this space type.
    #[serde(default)]
    pub collections: Vec<String>,
}

/// A permission set definition (`"type": "permission-set"`, primary `defs.main` only).
#[derive(Debug, Clone, Deserialize)]
pub struct PermissionSetDef {
    /// Developer-facing description.
    #[serde(default)]
    pub description: Option<String>,
    /// Human-readable title.
    #[serde(default)]
    pub title: Option<String>,
    /// Localized titles keyed by BCP 47 language tag.
    #[serde(default, rename = "title:lang")]
    pub title_lang: Option<HashMap<String, String>>,
    /// Human-readable detail text.
    #[serde(default)]
    pub detail: Option<String>,
    /// Localized detail text keyed by BCP 47 language tag.
    #[serde(default, rename = "detail:lang")]
    pub detail_lang: Option<HashMap<String, String>>,
    /// Permissions included in this set.
    #[serde(default)]
    pub permissions: Vec<PermissionDef>,
}

/// A single permission entry inside a [`PermissionSetDef`].
#[derive(Debug, Clone, Deserialize)]
pub struct PermissionDef {
    /// Must be `"permission"`.
    pub r#type: String,
    /// Resource kind (e.g., `"repo"`, `"rpc"`, `"space"`, `"blob"`, `"account"`, `"identity"`).
    pub resource: String,
    /// Resource-specific parameters.
    #[serde(flatten)]
    pub params: HashMap<String, serde_json::Value>,
}

/// A record definition — the main type for AT Protocol records.
#[derive(Debug, Clone, Deserialize)]
pub struct RecordDef {
    /// Key type for this record (e.g., "tid", "any", or a literal value).
    #[serde(default)]
    pub key: Option<String>,
    /// The object schema that defines the record's fields.
    pub record: ObjectDef,
    /// Human-readable description of this record type.
    #[serde(default)]
    pub description: Option<String>,
}

/// An object definition with named properties.
#[derive(Debug, Clone, Deserialize)]
pub struct ObjectDef {
    /// Property names that must be present.
    #[serde(default)]
    pub required: Vec<String>,
    /// Property names that may be null.
    #[serde(default)]
    pub nullable: Vec<String>,
    /// Field schemas keyed by property name.
    #[serde(default)]
    pub properties: HashMap<String, FieldSchema>,
    /// Human-readable description of this object type.
    #[serde(default)]
    pub description: Option<String>,
}

/// The schema for a single field within an object or array.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type")]
pub enum FieldSchema {
    #[serde(rename = "string")]
    String {
        #[serde(default, rename = "minLength")]
        min_length: Option<u64>,
        #[serde(default, rename = "maxLength")]
        max_length: Option<u64>,
        #[serde(default, rename = "minGraphemes")]
        min_graphemes: Option<u64>,
        #[serde(default, rename = "maxGraphemes")]
        max_graphemes: Option<u64>,
        #[serde(default, rename = "knownValues")]
        known_values: Vec<String>,
        #[serde(default)]
        r#enum: Option<Vec<String>>,
        #[serde(default)]
        format: Option<String>,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        default: Option<String>,
        #[serde(default, rename = "const")]
        const_val: Option<String>,
    },
    #[serde(rename = "integer")]
    Integer {
        #[serde(default)]
        minimum: Option<i64>,
        #[serde(default)]
        maximum: Option<i64>,
        #[serde(default)]
        r#enum: Option<Vec<i64>>,
        #[serde(default)]
        default: Option<i64>,
        #[serde(default, rename = "const")]
        const_val: Option<i64>,
        #[serde(default)]
        description: Option<String>,
    },
    #[serde(rename = "boolean")]
    Boolean {
        #[serde(default)]
        default: Option<bool>,
        #[serde(default, rename = "const")]
        const_val: Option<bool>,
        #[serde(default)]
        description: Option<String>,
    },
    #[serde(rename = "bytes")]
    Bytes {
        #[serde(default, rename = "minLength")]
        min_length: Option<u64>,
        #[serde(default, rename = "maxLength")]
        max_length: Option<u64>,
        #[serde(default)]
        description: Option<String>,
    },
    #[serde(rename = "cid-link")]
    CidLink {
        #[serde(default)]
        description: Option<String>,
    },
    #[serde(rename = "blob")]
    Blob {
        #[serde(default)]
        accept: Option<Vec<String>>,
        #[serde(default, rename = "maxSize")]
        max_size: Option<u64>,
        #[serde(default)]
        description: Option<String>,
    },
    #[serde(rename = "array")]
    Array {
        items: Box<FieldSchema>,
        #[serde(default, rename = "minLength")]
        min_length: Option<u64>,
        #[serde(default, rename = "maxLength")]
        max_length: Option<u64>,
        #[serde(default)]
        description: Option<String>,
    },
    #[serde(rename = "object")]
    Object(ObjectDef),
    #[serde(rename = "ref")]
    Ref {
        #[serde(rename = "ref")]
        reference: String,
        #[serde(default)]
        description: Option<String>,
    },
    #[serde(rename = "union")]
    Union {
        refs: Vec<String>,
        #[serde(default)]
        closed: Option<bool>,
        #[serde(default)]
        description: Option<String>,
    },
    #[serde(rename = "unknown")]
    Unknown {
        #[serde(default)]
        description: Option<String>,
    },
}

impl FieldSchema {
    /// The declared `default` value as JSON, if any.
    pub fn default_value(&self) -> Option<serde_json::Value> {
        match self {
            FieldSchema::String { default, .. } => default.clone().map(serde_json::Value::from),
            FieldSchema::Integer { default, .. } => default.map(serde_json::Value::from),
            FieldSchema::Boolean { default, .. } => default.map(serde_json::Value::from),
            _ => None,
        }
    }

    /// Returns the description field if present on this schema variant.
    pub fn description(&self) -> Option<&str> {
        match self {
            FieldSchema::String { description, .. }
            | FieldSchema::Integer { description, .. }
            | FieldSchema::Boolean { description, .. }
            | FieldSchema::Bytes { description, .. }
            | FieldSchema::CidLink { description, .. }
            | FieldSchema::Blob { description, .. }
            | FieldSchema::Array { description, .. }
            | FieldSchema::Ref { description, .. }
            | FieldSchema::Union { description, .. }
            | FieldSchema::Unknown { description, .. } => description.as_deref(),
            FieldSchema::Object(_) => None,
        }
    }
}

/// A query (XRPC GET) definition.
#[derive(Debug, Clone, Deserialize)]
pub struct QueryDef {
    /// Query parameters (sent as URL query string).
    #[serde(default)]
    pub parameters: Option<ParamsDef>,
    /// Response body schema.
    #[serde(default)]
    pub output: Option<BodyDef>,
    /// Human-readable description.
    #[serde(default)]
    pub description: Option<String>,
    /// Named errors this query may return.
    #[serde(default)]
    pub errors: Vec<ErrorDef>,
}

/// A procedure (XRPC POST) definition.
#[derive(Debug, Clone, Deserialize)]
pub struct ProcedureDef {
    /// Query parameters (sent as URL query string).
    #[serde(default)]
    pub parameters: Option<ParamsDef>,
    /// Request body schema.
    #[serde(default)]
    pub input: Option<BodyDef>,
    /// Response body schema.
    #[serde(default)]
    pub output: Option<BodyDef>,
    /// Human-readable description.
    #[serde(default)]
    pub description: Option<String>,
    /// Named errors this procedure may return.
    #[serde(default)]
    pub errors: Vec<ErrorDef>,
}

/// A subscription definition.
#[derive(Debug, Clone, Deserialize)]
pub struct SubscriptionDef {
    #[serde(default)]
    pub parameters: Option<ParamsDef>,
    #[serde(default)]
    pub message: Option<MessageDef>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub errors: Vec<ErrorDef>,
}

/// A request or response body.
#[derive(Debug, Clone, Deserialize)]
pub struct BodyDef {
    /// MIME type (e.g., "application/json", "application/vnd.ipld.car").
    pub encoding: String,
    /// Schema for the body content, if structured.
    #[serde(default)]
    pub schema: Option<FieldSchema>,
    /// Human-readable description.
    #[serde(default)]
    pub description: Option<String>,
}

/// Query/subscription parameter definitions.
///
/// These have `"type": "params"` in the JSON but are structurally similar to
/// objects with `properties` and `required`.
#[derive(Debug, Clone, Deserialize)]
pub struct ParamsDef {
    #[serde(default)]
    pub required: Vec<String>,
    #[serde(default)]
    pub properties: HashMap<String, FieldSchema>,
    #[serde(default)]
    pub description: Option<String>,
}

/// A subscription message definition.
#[derive(Debug, Clone, Deserialize)]
pub struct MessageDef {
    #[serde(default)]
    pub schema: Option<FieldSchema>,
    #[serde(default)]
    pub description: Option<String>,
}

/// An error that an endpoint can return.
#[derive(Debug, Clone, Deserialize)]
pub struct ErrorDef {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
}

/// A token definition (an opaque string constant).
#[derive(Debug, Clone, Deserialize)]
pub struct TokenDef {
    #[serde(default)]
    pub description: Option<String>,
}

/// A top-level string type definition.
#[derive(Debug, Clone, Deserialize)]
pub struct StringTypeDef {
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default, rename = "knownValues")]
    pub known_values: Vec<String>,
}

/// A top-level boolean type definition.
#[derive(Debug, Clone, Deserialize)]
pub struct BooleanTypeDef {
    #[serde(default)]
    pub description: Option<String>,
}

/// A top-level integer type definition.
#[derive(Debug, Clone, Deserialize)]
pub struct IntegerTypeDef {
    #[serde(default)]
    pub description: Option<String>,
}

/// A top-level bytes type definition.
#[derive(Debug, Clone, Deserialize)]
pub struct BytesTypeDef {
    #[serde(default)]
    pub description: Option<String>,
}

/// A top-level array type definition.
#[derive(Debug, Clone, Deserialize)]
pub struct ArrayTypeDef {
    pub items: FieldSchema,
    #[serde(default)]
    pub description: Option<String>,
}

/// Split a ref string into (target_nsid, def_name), resolving relative refs against
/// the given context NSID.
///
/// Examples:
/// - `"#replyRef"` with context `"app.bsky.feed.post"` → `("app.bsky.feed.post", "replyRef")`
/// - `"com.atproto.repo.defs#commitMeta"` → `("com.atproto.repo.defs", "commitMeta")`
/// - `"com.atproto.repo.strongRef"` → `("com.atproto.repo.strongRef", "main")`
pub fn split_ref<'a>(context_nsid: &str, reference: &'a str) -> (String, &'a str) {
    match reference.strip_prefix('#') {
        Some(def_name) => (context_nsid.to_owned(), def_name),
        None => {
            let (nsid, def_name) = resolve_ref("", reference);
            (nsid.to_owned(), def_name)
        }
    }
}

/// [`split_ref`] without allocating.
pub(crate) fn resolve_ref<'a>(context_nsid: &'a str, reference: &'a str) -> (&'a str, &'a str) {
    if let Some(def_name) = reference.strip_prefix('#') {
        (context_nsid, def_name)
    } else if let Some((nsid, def_name)) = reference.rsplit_once('#') {
        (nsid, def_name)
    } else {
        (reference, "main")
    }
}
