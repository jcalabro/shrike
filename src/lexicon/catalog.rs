use std::collections::HashMap;

use crate::cbor::cid::FastHashState;
use crate::lexicon::error::LexiconError;
use crate::lexicon::schema::{
    Def, FieldSchema, ObjectDef, ParamsDef, PermissionDef, PermissionSetDef, Schema, SpaceDef,
};
use crate::syntax::{Did, Language, Nsid, RecordKey};

pub(crate) struct PropKey {
    pub first_byte: u8,
    pub len: u16,
    pub is_nullable: bool,
    pub req_bit: u64,
    pub name: Box<str>,
}

pub(crate) struct FastObject {
    pub prop_keys: Box<[PropKey]>,
    pub prop_schemas: Box<[FieldSchema]>,
    pub required_mask: u64,
    /// Required property names corresponding to bits `0..required_names.len()` in `obj.required` order.
    pub required_names: Box<[(Box<str>, bool, bool)]>, // (name, has_default, is_nullable)
    /// Present only if an object declares > 64 required fields.
    pub over_64_fallback: bool,
}

impl FastObject {
    pub(crate) fn compile(obj: &ObjectDef) -> Self {
        let over_64 = obj.required.len() > 64;
        let mut required_names = Vec::with_capacity(obj.required.len());
        let mut req_bits: HashMap<&str, u64, FastHashState> =
            HashMap::with_capacity_and_hasher(obj.required.len(), FastHashState::default());
        let mut required_mask: u64 = 0;

        for (i, req) in obj.required.iter().enumerate() {
            let has_default = obj
                .properties
                .get(req)
                .is_some_and(|f| f.default_value().is_some());
            let is_nullable = obj.nullable.iter().any(|n| n == req);
            if !over_64 {
                let bit = 1u64 << i;
                req_bits.insert(req.as_str(), bit);
                if !has_default {
                    required_mask |= bit;
                }
            }
            required_names.push((req.as_str().into(), has_default, is_nullable));
        }

        // Sort properties in ascending `&str` byte order so `prop_keys` matches
        // `serde_json::Map` (`BTreeMap`) iteration order for a linear two-pointer scan.
        let mut sorted_props: Vec<(&String, &FieldSchema)> = obj.properties.iter().collect();
        sorted_props.sort_unstable_by(|(a, _), (b, _)| a.as_str().cmp(b.as_str()));

        let mut prop_keys = Vec::with_capacity(sorted_props.len());
        let mut prop_schemas = Vec::with_capacity(sorted_props.len());
        for (name, field_schema) in sorted_props {
            let is_nullable = obj.nullable.iter().any(|n| n == name);
            let req_bit = req_bits.get(name.as_str()).copied().unwrap_or(0);
            prop_keys.push(PropKey {
                first_byte: name.as_bytes().first().copied().unwrap_or(0),
                len: u16::try_from(name.len()).unwrap_or(u16::MAX),
                is_nullable,
                req_bit,
                name: name.as_str().into(),
            });
            prop_schemas.push(field_schema.clone());
        }

        FastObject {
            prop_keys: prop_keys.into_boxed_slice(),
            prop_schemas: prop_schemas.into_boxed_slice(),
            required_mask,
            required_names: required_names.into_boxed_slice(),
            over_64_fallback: over_64,
        }
    }
}

pub(crate) enum FastDef {
    Record(FastObject),
    Object(FastObject),
    Other,
}

pub(crate) struct CatalogEntry {
    pub schema: Schema,
    pub main_record: Option<FastObject>,
    pub fast_defs: HashMap<String, FastDef, FastHashState>,
}

/// A collection of parsed Lexicon schemas, keyed by NSID.
pub struct Catalog {
    schemas: HashMap<String, CatalogEntry, FastHashState>,
}

impl Catalog {
    /// Create a new, empty catalog.
    pub fn new() -> Self {
        Catalog {
            schemas: HashMap::default(),
        }
    }

    /// Parse a Lexicon JSON document and add it to the catalog.
    ///
    /// Returns an error if the JSON is invalid, the document has an unsupported
    /// lexicon version, or is missing required fields.
    pub fn add_schema(&mut self, json: &[u8]) -> Result<(), LexiconError> {
        let schema = check_schema(serde_json::from_slice(json)?)?;
        let mut main_record = None;
        let mut fast_defs =
            HashMap::with_capacity_and_hasher(schema.defs.len(), FastHashState::default());
        for (name, def) in &schema.defs {
            let compiled = match def {
                Def::Record(r) => {
                    let fo = FastObject::compile(&r.record);
                    if name == "main" {
                        main_record = Some(FastObject::compile(&r.record));
                    }
                    FastDef::Record(fo)
                }
                Def::Object(o) => FastDef::Object(FastObject::compile(o)),
                _ => FastDef::Other,
            };
            fast_defs.insert(name.clone(), compiled);
        }
        let id = schema.id.clone();
        self.schemas.insert(
            id,
            CatalogEntry {
                schema,
                main_record,
                fast_defs,
            },
        );
        Ok(())
    }

    /// Look up a schema by its NSID.
    #[inline]
    pub fn get(&self, nsid: &str) -> Option<&Schema> {
        self.schemas.get(nsid).map(|e| &e.schema)
    }

    #[inline]
    pub(crate) fn get_entry(&self, nsid: &str) -> Option<&CatalogEntry> {
        self.schemas.get(nsid)
    }

    /// Look up the `main` definition of the schema with the given NSID.
    #[inline]
    pub fn main_def(&self, nsid: &str) -> Option<&Def> {
        self.get(nsid)?.defs.get("main")
    }
}

impl Default for Catalog {
    fn default() -> Self {
        Self::new()
    }
}

/// Check a parsed Lexicon document the way [`Catalog::add_schema`] does.
pub(crate) fn check_schema(schema: Schema) -> Result<Schema, LexiconError> {
    if schema.lexicon != 1 {
        return Err(LexiconError::InvalidSchema(format!(
            "unsupported lexicon version {}",
            schema.lexicon
        )));
    }
    if schema.id.is_empty() {
        return Err(LexiconError::InvalidSchema("missing id".to_owned()));
    }
    for (def_name, def) in &schema.defs {
        check_def(&schema.id, def_name, def)?;
    }
    Ok(schema)
}

/// Structural checks the reference parser makes beyond the JSON shape.
fn check_def(schema_id: &str, def_name: &str, def: &Def) -> Result<(), LexiconError> {
    match def {
        Def::Record(r) => check_object(&r.record),
        Def::Object(o) => check_object(o),
        Def::Query(q) => {
            check_params(q.parameters.as_ref())?;
            check_body(q.output.as_ref().and_then(|b| b.schema.as_ref()))
        }
        Def::Procedure(p) => {
            check_params(p.parameters.as_ref())?;
            check_body(p.input.as_ref().and_then(|b| b.schema.as_ref()))?;
            check_body(p.output.as_ref().and_then(|b| b.schema.as_ref()))
        }
        Def::Subscription(s) => {
            check_params(s.parameters.as_ref())?;
            check_body(s.message.as_ref().and_then(|m| m.schema.as_ref()))
        }
        Def::ArrayDef(a) => check_field(&a.items),
        Def::Space(space) => check_space_def(def_name, space),
        Def::PermissionSet(ps) => check_permission_set_def(schema_id, def_name, ps),
        _ => Ok(()),
    }
}

fn check_lang_dict(
    dict: Option<&HashMap<String, String>>,
    field: &str,
) -> Result<(), LexiconError> {
    let Some(dict) = dict else {
        return Ok(());
    };
    for lang in dict.keys() {
        if Language::validate(lang).is_err() {
            return Err(LexiconError::InvalidSchema(format!(
                "invalid language tag {lang:?} in {field}"
            )));
        }
    }
    Ok(())
}

fn check_space_def(def_name: &str, space: &SpaceDef) -> Result<(), LexiconError> {
    if def_name != "main" {
        return Err(LexiconError::InvalidSchema(format!(
            "space definition must be named \"main\" (got {def_name:?})"
        )));
    }
    if let Some(ref title) = space.title
        && (title.is_empty() || title.len() > 64)
    {
        return Err(LexiconError::InvalidSchema(format!(
            "space title must be 1..=64 bytes (got {})",
            title.len()
        )));
    }
    check_lang_dict(space.title_lang.as_ref(), "title:lang")?;
    let valid_key = matches!(space.key.as_str(), "tid" | "nsid" | "any")
        || space
            .key
            .strip_prefix("literal:")
            .is_some_and(|lit| RecordKey::validate(lit).is_ok());
    if !valid_key {
        return Err(LexiconError::InvalidSchema(format!(
            "invalid space key type: {:?}",
            space.key
        )));
    }
    for coll in &space.collections {
        if Nsid::validate(coll).is_err() {
            return Err(LexiconError::InvalidSchema(format!(
                "invalid space collection NSID: {coll:?}"
            )));
        }
    }
    Ok(())
}

fn check_permission_set_def(
    schema_id: &str,
    def_name: &str,
    ps: &PermissionSetDef,
) -> Result<(), LexiconError> {
    if def_name != "main" {
        return Err(LexiconError::InvalidSchema(format!(
            "permission-set definition must be named \"main\" (got {def_name:?})"
        )));
    }
    check_lang_dict(ps.title_lang.as_ref(), "title:lang")?;
    check_lang_dict(ps.detail_lang.as_ref(), "detail:lang")?;
    for perm in &ps.permissions {
        check_permission_def(schema_id, perm)?;
    }
    Ok(())
}

fn is_param_scalar(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::Bool(_) | serde_json::Value::String(_) => true,
        serde_json::Value::Number(n) => n.is_i64() || n.is_u64(),
        _ => false,
    }
}

fn is_param_value(val: &serde_json::Value) -> bool {
    match val {
        serde_json::Value::Array(items) => items.iter().all(is_param_scalar),
        other => is_param_scalar(other),
    }
}

fn is_parent_authority_of(set_nsid: &str, target: &str) -> bool {
    let Some(group_end) = set_nsid.rfind('.') else {
        return false;
    };
    target != "*"
        && target.len() > group_end + 1
        && target.as_bytes()[..=group_end] == set_nsid.as_bytes()[..=group_end]
}

fn check_permission_def(schema_id: &str, perm: &PermissionDef) -> Result<(), LexiconError> {
    if perm.r#type != "permission" {
        return Err(LexiconError::InvalidSchema(format!(
            "permission entry must have type \"permission\" (got {:?})",
            perm.r#type
        )));
    }
    if perm.resource.is_empty() {
        return Err(LexiconError::InvalidSchema(
            "permission resource must be non-empty".into(),
        ));
    }
    for (k, v) in &perm.params {
        if !is_param_value(v) {
            return Err(LexiconError::InvalidSchema(format!(
                "permission param {k:?} must be a boolean, integer, string, or array thereof"
            )));
        }
    }
    if perm.resource == "space" {
        for key in perm.params.keys() {
            if !matches!(
                key.as_str(),
                "spaceType" | "authority" | "skey" | "collection" | "action" | "manage"
            ) {
                return Err(LexiconError::InvalidSchema(format!(
                    "unknown space permission param: {key:?}"
                )));
            }
        }
        let Some(space_type_val) = perm.params.get("spaceType") else {
            return Err(LexiconError::InvalidSchema(
                "space permission in permission-set requires spaceType".into(),
            ));
        };
        let Some(space_type) = space_type_val.as_str() else {
            return Err(LexiconError::InvalidSchema(
                "space permission spaceType must be a string".into(),
            ));
        };
        if space_type == "*" || Nsid::validate(space_type).is_err() {
            return Err(LexiconError::InvalidSchema(format!(
                "invalid spaceType {space_type:?} in permission-set"
            )));
        }
        if !is_parent_authority_of(schema_id, space_type) {
            return Err(LexiconError::InvalidSchema(format!(
                "spaceType {space_type:?} is outside permission-set namespace {schema_id:?}"
            )));
        }
        if let Some(auth_val) = perm.params.get("authority") {
            let Some(auth) = auth_val.as_str() else {
                return Err(LexiconError::InvalidSchema(
                    "space permission authority must be a string".into(),
                ));
            };
            if auth != "self" && auth != "*" && Did::validate(auth).is_err() {
                return Err(LexiconError::InvalidSchema(format!(
                    "invalid space permission authority: {auth:?}"
                )));
            }
        }
        if let Some(skey_val) = perm.params.get("skey") {
            let Some(skey) = skey_val.as_str() else {
                return Err(LexiconError::InvalidSchema(
                    "space permission skey must be a string".into(),
                ));
            };
            if skey != "*" && RecordKey::validate(skey).is_err() {
                return Err(LexiconError::InvalidSchema(format!(
                    "invalid space permission skey: {skey:?}"
                )));
            }
        }
        if let Some(coll_val) = perm.params.get("collection") {
            check_string_or_array(coll_val, "collection", |c| {
                c == "*" || Nsid::validate(c).is_ok()
            })?;
        }
        if let Some(act_val) = perm.params.get("action") {
            check_string_or_array(act_val, "action", |a| {
                matches!(a, "read" | "read_self" | "create" | "update" | "delete")
            })?;
        }
        if let Some(mgr_val) = perm.params.get("manage") {
            check_string_or_array(mgr_val, "manage", |m| {
                matches!(m, "create" | "update" | "delete")
            })?;
        }
    }
    Ok(())
}

fn check_string_or_array(
    val: &serde_json::Value,
    field: &str,
    valid: impl Fn(&str) -> bool,
) -> Result<(), LexiconError> {
    match val {
        serde_json::Value::String(s) => {
            if !valid(s) {
                return Err(LexiconError::InvalidSchema(format!(
                    "invalid {field} value: {s:?}"
                )));
            }
            Ok(())
        }
        serde_json::Value::Array(items) => {
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err(LexiconError::InvalidSchema(format!(
                        "{field} array items must be strings"
                    )));
                };
                if !valid(s) {
                    return Err(LexiconError::InvalidSchema(format!(
                        "invalid {field} value: {s:?}"
                    )));
                }
            }
            Ok(())
        }
        _ => Err(LexiconError::InvalidSchema(format!(
            "{field} must be a string or array of strings"
        ))),
    }
}

fn check_body(schema: Option<&FieldSchema>) -> Result<(), LexiconError> {
    schema.map_or(Ok(()), check_field)
}

fn check_params(params: Option<&ParamsDef>) -> Result<(), LexiconError> {
    let Some(params) = params else {
        return Ok(());
    };
    check_required(&params.required, |name| {
        params.properties.contains_key(name)
    })?;
    params.properties.values().try_for_each(check_field)
}

fn check_object(obj: &ObjectDef) -> Result<(), LexiconError> {
    check_required(&obj.required, |name| obj.properties.contains_key(name))?;
    obj.properties.values().try_for_each(check_field)
}

fn check_required(
    required: &[String],
    declared: impl Fn(&str) -> bool,
) -> Result<(), LexiconError> {
    match required.iter().find(|name| !declared(name)) {
        Some(name) => Err(LexiconError::InvalidSchema(format!(
            "Required field \"{name}\" not defined"
        ))),
        None => Ok(()),
    }
}

fn check_field(field: &FieldSchema) -> Result<(), LexiconError> {
    match field {
        FieldSchema::Object(o) => check_object(o),
        FieldSchema::Array { items, .. } => check_field(items),
        FieldSchema::Ref { reference, .. } => check_ref(reference),
        FieldSchema::Union { refs, .. } => refs.iter().try_for_each(|r| check_ref(r)),
        _ => Ok(()),
    }
}

fn check_ref(reference: &str) -> Result<(), LexiconError> {
    if reference.matches('#').count() > 1 {
        return Err(LexiconError::InvalidSchema(format!(
            "ref {reference:?} can only have one hash segment"
        )));
    }
    Ok(())
}
