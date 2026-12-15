use std::collections::HashSet;
use std::fmt::Write;

use shrike::lexicon::{FieldSchema, ObjectDef};

use crate::gen_struct::GenContext;
use crate::gen_union;
use crate::util;

/// Info about a struct field needed for CBOR code generation.
struct CborField {
    /// The JSON/CBOR map key name (e.g. "createdAt").
    json_name: String,
    /// The Rust field name (e.g. "created_at").
    rust_field: String,
    /// The Rust type string (e.g. "String", "Option<i64>", "Vec<String>").
    rust_type: String,
    /// The kind of encoding needed.
    kind: FieldKind,
    /// Whether this field is required (not optional). A `required && nullable`
    /// field is NOT `required` here (its Rust type is `Option<T>`), but is
    /// `nullable` — see below.
    required: bool,
    /// Whether this field is `required` in the lexicon AND `nullable`. Such a
    /// field is `Option<T>` in Rust but its key must ALWAYS be present in the
    /// encoded map (CBOR null when `None`), and decode must accept null → None.
    /// This is distinct from a plain optional field, whose key is omitted when
    /// absent.
    nullable: bool,
}

/// Classification of field types for encoding/decoding dispatch.
enum FieldKind {
    /// String field: encode as CBOR text.
    Text,
    /// Typed syntax field (e.g. crate::syntax::Datetime): encode as CBOR text via `.as_str()` / `.to_string()`.
    /// The String is the fully-qualified Rust type (e.g. "crate::syntax::Datetime").
    SyntaxText(String),
    /// Integer field: encode as CBOR i64.
    Integer,
    /// Boolean field: encode as CBOR bool.
    Bool,
    /// Bytes field (base64 in JSON, raw bytes in CBOR) -- stored as String in Rust.
    Bytes,
    /// CidLink: encode as CBOR CID (tag 42).
    CidLink,
    /// Blob: encode as nested struct.
    Blob,
    /// Nested struct with its own encode_cbor/decode_cbor.
    Struct,
    /// Union type with its own encode_cbor/decode_cbor.
    Union,
    /// Vec<T> where T is some inner type.
    Array {
        inner: Box<FieldKind>,
        inner_type: String,
    },
    /// serde_json::Value -- skip in CBOR for now.
    JsonValue,
}

/// Generate `to_cbor`, `encode_cbor`, `from_cbor`, and `decode_cbor` impl block
/// for a struct. Returns the generated code as a string.
pub fn gen_cbor_impl(
    ctx: &GenContext<'_>,
    type_name: &str,
    obj: &ObjectDef,
) -> Result<String, String> {
    gen_cbor_impl_inner(ctx, type_name, obj, None)
}

/// As [`gen_cbor_impl`], but for record defs: `type_nsid` is the record's NSID,
/// emitted as a synthetic `$type` field so the encoded DAG-CBOR carries the
/// record's type discriminator (required for a correct record CID).
pub fn gen_record_cbor_impl(
    ctx: &GenContext<'_>,
    type_name: &str,
    obj: &ObjectDef,
    type_nsid: &str,
) -> Result<String, String> {
    gen_cbor_impl_inner(ctx, type_name, obj, Some(type_nsid))
}

fn gen_cbor_impl_inner(
    ctx: &GenContext<'_>,
    type_name: &str,
    obj: &ObjectDef,
    type_nsid: Option<&str>,
) -> Result<String, String> {
    let required: HashSet<&str> = obj.required.iter().map(|s| s.as_str()).collect();
    let nullable: HashSet<&str> = obj.nullable.iter().map(|s| s.as_str()).collect();

    let mut field_names: Vec<&String> = obj.properties.keys().collect();
    field_names.sort();

    // Build field info.
    let mut fields: Vec<CborField> = Vec::new();

    // Records carry a synthetic, always-present `$type` field set to the
    // record's NSID. It is a normal field for CBOR purposes (sorted into key
    // order, emitted as text); on the Rust side it is the `r#type` String.
    // It is required on encode but tolerant on decode (defaults to the NSID),
    // matching atmos/TS which always emit `$type` but do not hard-fail when a
    // record arrives without it.
    if type_nsid.is_some() {
        fields.push(CborField {
            json_name: "$type".to_string(),
            rust_field: "r#type".to_string(),
            rust_type: "String".to_string(),
            kind: FieldKind::Text,
            required: true,
            nullable: false,
        });
    }

    for json_name in &field_names {
        let json_name_str: &str = json_name;
        let field_schema = &obj.properties[json_name_str];
        let is_nullable = required.contains(json_name_str) && nullable.contains(json_name_str);
        let is_required = required.contains(json_name_str) && !nullable.contains(json_name_str);

        let rust_field = util::rust_field_name(json_name_str);
        let (rust_type, _) = crate::gen_struct::resolve_field_type(
            ctx,
            type_name,
            json_name_str,
            field_schema,
            is_required,
        )?;
        let kind = classify_field(ctx, field_schema, &rust_type);

        fields.push(CborField {
            json_name: json_name_str.to_string(),
            rust_field,
            rust_type,
            kind,
            required: is_required,
            nullable: is_nullable,
        });
    }

    // Sort fields by CBOR key order (pre-sorted at code-gen time).
    fields.sort_by(|a, b| cbor_key_cmp(&a.json_name, &b.json_name));

    let mut out = String::new();
    writeln!(out, "impl {type_name} {{").ok();
    gen_to_cbor(&mut out, &fields);
    out.push('\n');
    gen_from_cbor(&mut out, type_name, &fields, type_nsid);
    writeln!(out, "}}").ok();
    gen_borrowed_view(&mut out, type_name, &fields, type_nsid);
    Ok(out)
}

/// Experimental lending record representation. Text and nested objects borrow
/// the validated input; complex array/union fields retain their existing owned
/// decoders. No schema names or workload assumptions enter this decision.
fn view_type(field: &CborField) -> String {
    let optional = field.rust_type.starts_with("Option<");
    let inner = if optional {
        &field.rust_type[7..field.rust_type.len() - 1]
    } else {
        &field.rust_type
    };
    let result = match &field.kind {
        FieldKind::Text => "&'a str".to_owned(),
        FieldKind::SyntaxText(ty)
            if matches!(
                ty.as_str(),
                "crate::syntax::AtUri" | "crate::syntax::Datetime"
            ) =>
        {
            format!("{ty}Ref<'a>")
        }
        FieldKind::Struct => format!("{inner}CborView<'a>"),
        _ => inner.to_owned(),
    };
    if optional {
        format!("Option<{result}>")
    } else {
        result
    }
}

fn gen_borrowed_view(out: &mut String, name: &str, fields: &[CborField], nsid: Option<&str>) {
    writeln!(
        out,
        "\n/// A validated CBOR view. Borrowed fields cannot outlive the input."
    )
    .ok();
    writeln!(out, "#[derive(Debug)]\npub struct {name}CborView<'a> {{").ok();
    for field in fields {
        writeln!(out, "    pub {}: {},", field.rust_field, view_type(field)).ok();
    }
    writeln!(
        out,
        "    pub extra_cbor: Vec<(&'a str, &'a [u8])>,\n    raw_cbor: &'a [u8],\n}}"
    )
    .ok();
    writeln!(out, "impl<'a> {name}CborView<'a> {{").ok();
    writeln!(
        out,
        "    #[inline]\n    pub fn from_cbor(data: &'a [u8]) -> Result<Self, crate::cbor::CborError> {{"
    )
    .ok();
    writeln!(out, "        let mut decoder = crate::cbor::Decoder::new(data);\n        let result = Self::decode_cbor(&mut decoder)?;").ok();
    writeln!(out, "        if !decoder.is_empty() {{ return Err(crate::cbor::CborError::InvalidCbor(\"trailing data\".into())); }}\n        Ok(result)\n    }}").ok();
    writeln!(
        out,
        "    pub fn to_owned(&self) -> Result<{name}, crate::cbor::CborError> {{ Ok({name} {{"
    )
    .ok();
    for f in fields {
        let field = &f.rust_field;
        let optional = f.rust_type.starts_with("Option<");
        let source = if optional {
            "value".to_owned()
        } else {
            format!("self.{field}")
        };
        let value = match &f.kind {
            FieldKind::Text => {
                if optional {
                    "(*value).to_owned()".to_owned()
                } else {
                    format!("{source}.to_owned()")
                }
            }
            FieldKind::SyntaxText(ty)
                if matches!(
                    ty.as_str(),
                    "crate::syntax::AtUri" | "crate::syntax::Datetime"
                ) =>
            {
                if optional {
                    "(*value).to_owned()".to_owned()
                } else {
                    format!("{source}.to_owned()")
                }
            }
            FieldKind::Struct => format!("{source}.to_owned()?"),
            FieldKind::Integer | FieldKind::Bool => {
                if optional {
                    "*value".to_owned()
                } else {
                    source.clone()
                }
            }
            FieldKind::SyntaxText(ty) if ty == "crate::syntax::Tid" => {
                if optional {
                    "*value".to_owned()
                } else {
                    source.clone()
                }
            }
            _ => format!("{source}.clone()"),
        };
        let value = if optional {
            if view_type(f) == f.rust_type {
                if matches!(f.kind, FieldKind::Integer | FieldKind::Bool)
                    || matches!(&f.kind, FieldKind::SyntaxText(ty) if ty == "crate::syntax::Tid")
                {
                    format!("self.{field}")
                } else {
                    format!("self.{field}.clone()")
                }
            } else if matches!(f.kind, FieldKind::Struct) {
                format!("self.{field}.as_ref().map(|value| value.to_owned()).transpose()?")
            } else {
                format!("self.{field}.as_ref().map(|value| {value})")
            }
        } else {
            value
        };
        writeln!(out, "        {field}: {value},").ok();
    }
    writeln!(out, "        extra: std::collections::HashMap::new(),
        extra_cbor: self.extra_cbor.iter().map(|(key, value)| ((*key).to_owned(), value.to_vec())).collect(),
    }}) }}").ok();
    writeln!(
        out,
        "    /// The original input, unaffected by changes to public view fields.
    pub fn original_cbor(&self) -> &'a [u8] {{ self.raw_cbor }}"
    )
    .ok();
    writeln!(out, "    #[inline]\n    pub fn decode_cbor(decoder: &mut crate::cbor::Decoder<'a>) -> Result<Self, crate::cbor::CborError> {{\n        let start = decoder.position();").ok();
    for f in fields.iter().filter(|f| !is_json_only(&f.kind)) {
        let clean = clean_field_name(&f.rust_field);
        let ty = view_type(f);
        if ty.starts_with("Vec<") {
            writeln!(out, "        let mut field_{clean}: {ty} = Vec::new();").ok();
        } else if ty.starts_with("Option<") {
            writeln!(out, "        let mut field_{clean}: {ty} = None;").ok();
        } else {
            writeln!(out, "        let mut field_{clean}: Option<{ty}> = None;").ok();
        }
    }
    writeln!(out, "        let mut extra_cbor = Vec::new();\n        let mut entries = decoder.map_entries()?;").ok();
    for f in fields.iter().filter(|f| !is_json_only(&f.kind)) {
        let mut encoded = Vec::new();
        shrike::cbor::Encoder::new(&mut encoded)
            .encode_text(&f.json_name)
            .map_err(|_| ())
            .ok();
        let literal = encoded
            .iter()
            .map(|b| format!("\\x{b:02x}"))
            .collect::<String>();
        writeln!(
            out,
            "        entries.try_field(b\"{literal}\", |decoder| {{"
        )
        .ok();
        gen_view_decode_field(out, f, &clean_field_name(&f.rust_field));
        writeln!(out, "            Ok(())\n        }})?;").ok();
    }
    writeln!(out, "        while let Some(result) = entries.next_raw(|key, decoder| {{\n            match key {{").ok();
    for f in fields.iter().filter(|f| !is_json_only(&f.kind)) {
        let clean = clean_field_name(&f.rust_field);
        writeln!(out, "                b{:?} => {{", f.json_name).ok();
        gen_view_decode_field(out, f, &clean);
        writeln!(out, "                }}").ok();
    }
    writeln!(out, "                _ => {{\n                    let key = crate::cbor::decode::str_from_utf8_cbor(key)?;\n                    let start = decoder.position();\n                    decoder.skip_value()?;\n                    extra_cbor.push((key, &decoder.raw_input()[start..decoder.position()]));\n                }}\n            }}\n            Ok(())\n        }}) {{ result?; }}\n        drop(entries);\n        Ok(Self {{").ok();
    for f in fields {
        let name = &f.rust_field;
        let clean = clean_field_name(name);
        if is_json_only(&f.kind) {
            writeln!(out, "            {name}: Default::default(),").ok();
        } else if f.rust_type.starts_with("Option<") || f.rust_type.starts_with("Vec<") {
            writeln!(out, "            {name}: field_{clean},").ok();
        } else if f.json_name == "$type" && nsid.is_some() {
            writeln!(
                out,
                "            {name}: field_{clean}.unwrap_or({:?}),",
                nsid.unwrap_or_default()
            )
            .ok();
        } else {
            writeln!(out, "            {name}: field_{clean}.ok_or_else(|| crate::cbor::CborError::InvalidCbor(\"missing required field '{}'\".into()))?,", f.json_name).ok();
        }
    }
    writeln!(out, "            extra_cbor,\n            raw_cbor: &decoder.raw_input()[start..decoder.position()],\n        }})\n    }}\n}}").ok();
}

fn gen_view_decode_field(out: &mut String, f: &CborField, clean: &str) {
    if f.nullable {
        writeln!(
            out,
            "                    if !decoder.consume_null_checked()? {{"
        )
        .ok();
    }
    match &f.kind {
        FieldKind::Text => {
            writeln!(
                out,
                "                    field_{clean} = Some(decoder.text()?);"
            )
            .ok();
        }
        FieldKind::SyntaxText(ty)
            if matches!(
                ty.as_str(),
                "crate::syntax::AtUri" | "crate::syntax::Datetime"
            ) =>
        {
            writeln!(out, "                    field_{clean} = Some({ty}Ref::try_from(decoder.text()?).map_err(|e| crate::cbor::CborError::InvalidCbor(e.to_string()))?);").ok();
        }
        FieldKind::Struct => {
            let ty = view_type(f);
            let ty = ty
                .strip_prefix("Option<")
                .and_then(|s| s.strip_suffix('>'))
                .unwrap_or(&ty);
            let ty = ty.replace("<'a>", "");
            writeln!(
                out,
                "                    field_{clean} = Some({ty}::decode_cbor(decoder)?);"
            )
            .ok();
        }
        _ => {
            gen_decode_field_streamed(out, f, clean, "                    ");
        }
    }
    if f.nullable {
        writeln!(out, "                    }}").ok();
    }
}

/// Generate CBOR encode/decode methods for a union enum type.
pub fn gen_union_cbor(
    ctx: &GenContext<'_>,
    type_name: &str,
    refs: &[String],
    closed: Option<bool>,
) -> Result<String, String> {
    let is_closed = closed.unwrap_or(false);

    // Gather variant info.
    let mut variant_names = Vec::new();
    let mut type_ids = Vec::new();
    let mut type_id_aliases: Vec<Option<String>> = Vec::new();
    let mut qualified_types = Vec::new();

    for ref_str in refs {
        let variant_name = gen_union::variant_short_name(&ctx.schema.id, ref_str);
        let (target_nsid, def_name) = shrike::lexicon::split_ref(&ctx.schema.id, ref_str);
        let is_main = def_name == "main";
        let type_id = if is_main {
            target_nsid.clone()
        } else {
            format!("{target_nsid}#{def_name}")
        };
        // Accept the non-conformant explicit `nsid#main` form as an alias for a
        // main def (matching the TS reference); always emit the bare NSID.
        let type_id_alias = is_main.then(|| format!("{target_nsid}#main"));
        let resolved = crate::resolver::resolve_ref(ctx.cfg, &ctx.schema.id, ref_str, ctx.schemas)?;
        let qualified = if resolved.nsid == ctx.schema.id {
            resolved.type_name.clone()
        } else {
            format!("{}::{}", resolved.module_path, resolved.type_name)
        };
        variant_names.push(variant_name);
        type_ids.push(type_id);
        type_id_aliases.push(type_id_alias);
        qualified_types.push(qualified);
    }

    let mut out = String::new();
    writeln!(out, "impl {type_name} {{").ok();

    // to_cbor
    writeln!(
        out,
        "    pub fn to_cbor(&self) -> Result<Vec<u8>, crate::cbor::CborError> {{"
    )
    .ok();
    writeln!(out, "        let mut buf = Vec::with_capacity(128);").ok();
    writeln!(out, "        self.encode_cbor(&mut buf)?;").ok();
    writeln!(out, "        Ok(buf)").ok();
    writeln!(out, "    }}").ok();
    out.push('\n');

    // encode_cbor
    writeln!(
        out,
        "    pub fn encode_cbor(&self, buf: &mut Vec<u8>) -> Result<(), crate::cbor::CborError> {{"
    )
    .ok();
    writeln!(out, "        match self {{").ok();
    for v in &variant_names {
        writeln!(
            out,
            "            {type_name}::{v}(inner) => inner.encode_cbor(buf),"
        )
        .ok();
    }
    if !is_closed {
        writeln!(out, "            {type_name}::Unknown(v) => {{").ok();
        writeln!(out, "                if let Some(ref data) = v.cbor {{").ok();
        writeln!(out, "                    buf.extend_from_slice(data);").ok();
        writeln!(out, "                    Ok(())").ok();
        writeln!(out, "                }} else {{").ok();
        writeln!(out, "                    Err(crate::cbor::CborError::InvalidCbor(\"no CBOR data for unknown union variant\".into()))").ok();
        writeln!(out, "                }}").ok();
        writeln!(out, "            }}").ok();
    }
    writeln!(out, "        }}").ok();
    writeln!(out, "    }}").ok();
    out.push('\n');

    // from_cbor
    writeln!(
        out,
        "    pub fn from_cbor(data: &[u8]) -> Result<Self, crate::cbor::CborError> {{"
    )
    .ok();
    writeln!(
        out,
        "        let mut decoder = crate::cbor::Decoder::new(data);"
    )
    .ok();
    writeln!(
        out,
        "        let result = Self::decode_cbor(&mut decoder)?;"
    )
    .ok();
    writeln!(out, "        if !decoder.is_empty() {{").ok();
    writeln!(
        out,
        "            return Err(crate::cbor::CborError::InvalidCbor(\"trailing data\".into()));"
    )
    .ok();
    writeln!(out, "        }}").ok();
    writeln!(out, "        Ok(result)").ok();
    writeln!(out, "    }}").ok();
    out.push('\n');

    // decode_cbor
    writeln!(out, "    pub fn decode_cbor(decoder: &mut crate::cbor::Decoder) -> Result<Self, crate::cbor::CborError> {{").ok();
    writeln!(out, "        let probe = decoder.probe_union()?;").ok();
    writeln!(out, "        match probe.type_str() {{").ok();

    for (i, v) in variant_names.iter().enumerate() {
        let type_id = &type_ids[i];
        let qualified = &qualified_types[i];
        match &type_id_aliases[i] {
            Some(alias) => {
                writeln!(out, "            {type_id:?} | {alias:?} => {{").ok();
            }
            None => {
                writeln!(out, "            {type_id:?} => {{").ok();
            }
        }
        writeln!(
            out,
            "                let inner = {qualified}::decode_cbor(probe.into_decoder())?;"
        )
        .ok();
        writeln!(out, "                Ok({type_name}::{v}(Box::new(inner)))").ok();
        writeln!(out, "            }}").ok();
    }
    if is_closed {
        writeln!(out, "            _ => {{").ok();
        writeln!(out, "                let (other, _) = probe.finish_raw()?;").ok();
        writeln!(out, "                Err(crate::cbor::CborError::InvalidCbor(format!(\"unknown type {{:?}} in closed union {type_name}\", other)))").ok();
        writeln!(out, "            }}").ok();
    } else {
        writeln!(out, "            _ => {{").ok();
        writeln!(
            out,
            "                let (type_str, raw) = probe.finish_raw()?;"
        )
        .ok();
        writeln!(
            out,
            "                Ok({type_name}::Unknown(crate::api::UnknownUnionVariant {{"
        )
        .ok();
        writeln!(out, "                    r#type: type_str.to_string(),").ok();
        writeln!(out, "                    json: None,").ok();
        writeln!(out, "                    cbor: Some(raw.to_vec()),").ok();
        writeln!(out, "                }}))").ok();
        writeln!(out, "            }}").ok();
    }
    writeln!(out, "        }}").ok();
    writeln!(out, "    }}").ok();
    writeln!(out, "}}").ok();

    Ok(out)
}

// ─── to_cbor / encode_cbor ─────────────────────────────────────────

fn estimated_cbor_capacity(fields: &[CborField]) -> usize {
    let mut cap = 16usize;
    let mut has_optional = false;
    for f in fields.iter().filter(|f| !is_json_only(&f.kind)) {
        if f.required || f.nullable {
            let val_est = match &f.kind {
                FieldKind::Bool | FieldKind::Integer => 3,
                FieldKind::CidLink => 41,
                FieldKind::Blob => 96,
                FieldKind::Struct | FieldKind::Union => 64,
                FieldKind::SyntaxText(ty) if ty == "crate::syntax::Tid" => 14,
                FieldKind::SyntaxText(ty) if ty == "crate::syntax::Datetime" => 26,
                FieldKind::SyntaxText(_) => 34,
                FieldKind::Text => 28,
                FieldKind::Bytes | FieldKind::Array { .. } | FieldKind::JsonValue => 16,
            };
            cap += 1 + f.json_name.len() + val_est;
        } else {
            has_optional = true;
        }
    }
    if has_optional {
        cap += 32;
    }
    cap
}

fn gen_to_cbor(out: &mut String, fields: &[CborField]) {
    let est_cap = estimated_cbor_capacity(fields);
    // to_cbor: convenience wrapper
    writeln!(
        out,
        "    pub fn to_cbor(&self) -> Result<Vec<u8>, crate::cbor::CborError> {{"
    )
    .ok();
    writeln!(out, "        let mut buf = Vec::with_capacity({est_cap});").ok();
    writeln!(out, "        self.encode_cbor(&mut buf)?;").ok();
    writeln!(out, "        Ok(buf)").ok();
    writeln!(out, "    }}").ok();
    out.push('\n');

    // encode_cbor: write directly to buf (no Encoder wrapper needed for nested calls)
    writeln!(
        out,
        "    pub fn encode_cbor(&self, buf: &mut Vec<u8>) -> Result<(), crate::cbor::CborError> {{"
    )
    .ok();

    // Filter out JSON-only fields.
    let cbor_fields: Vec<&CborField> = fields.iter().filter(|f| !is_json_only(&f.kind)).collect();

    // A nullable field's key is ALWAYS present (null when None), so it counts
    // toward the fixed map size like a required field. Only plain-optional
    // fields are conditionally counted.
    let always_present_count = cbor_fields
        .iter()
        .filter(|f| f.required || f.nullable)
        .count();
    let optional_fields: Vec<&&CborField> = cbor_fields
        .iter()
        .filter(|f| !f.required && !f.nullable)
        .collect();

    writeln!(out, "        if self.extra_cbor.is_empty() {{").ok();
    writeln!(out, "            // Fast path: no extra fields to merge.").ok();

    // Count the map size.
    if optional_fields.is_empty() {
        writeln!(out, "            let count = {always_present_count}u64;").ok();
    } else {
        writeln!(
            out,
            "            let mut count = {always_present_count}u64;"
        )
        .ok();
        for f in &optional_fields {
            let check = option_check(f);
            writeln!(out, "            if {check} {{ count += 1; }}").ok();
        }
    }
    writeln!(
        out,
        "            crate::cbor::Encoder::new(&mut *buf).encode_map_header(count)?;"
    )
    .ok();

    // Emit fields in pre-sorted order.
    for f in &cbor_fields {
        let key = &f.json_name;
        if f.required {
            writeln!(
                out,
                "            crate::cbor::Encoder::new(&mut *buf).encode_text({key:?})?;"
            )
            .ok();
            gen_encode_field(out, f, "            ");
        } else if f.nullable {
            // Always emit the key; value is the field or CBOR null.
            writeln!(
                out,
                "            crate::cbor::Encoder::new(&mut *buf).encode_text({key:?})?;"
            )
            .ok();
            writeln!(out, "            match &self.{} {{", f.rust_field).ok();
            writeln!(out, "                Some(val) => {{").ok();
            gen_encode_value(out, &f.kind, "val", "                    ", true);
            writeln!(out, "                }}").ok();
            writeln!(
                out,
                "                None => {{ crate::cbor::Encoder::new(&mut *buf).encode_null()?; }}"
            )
            .ok();
            writeln!(out, "            }}").ok();
        } else {
            let check = option_check(f);
            writeln!(out, "            if {check} {{").ok();
            writeln!(
                out,
                "                crate::cbor::Encoder::new(&mut *buf).encode_text({key:?})?;"
            )
            .ok();
            gen_encode_field(out, f, "                ");
            writeln!(out, "            }}").ok();
        }
    }

    writeln!(out, "        }} else {{").ok();
    writeln!(
        out,
        "            // Slow path: merge known fields with extra_cbor, sort, encode."
    )
    .ok();
    writeln!(
        out,
        "            let mut pairs: Vec<(&str, Vec<u8>)> = Vec::new();"
    )
    .ok();

    // Encode each known field into a temporary buffer.
    for f in &cbor_fields {
        let key = &f.json_name;
        if f.required {
            writeln!(out, "            {{").ok();
            writeln!(out, "                let mut vbuf = Vec::new();").ok();
            gen_encode_field_vbuf(out, f, "                ");
            writeln!(out, "                pairs.push(({key:?}, vbuf));").ok();
            writeln!(out, "            }}").ok();
        } else if f.nullable {
            // Always push a pair; value is the field or CBOR null.
            writeln!(out, "            {{").ok();
            writeln!(out, "                let mut vbuf = Vec::new();").ok();
            writeln!(out, "                match &self.{} {{", f.rust_field).ok();
            writeln!(out, "                    Some(val) => {{").ok();
            gen_encode_value_vbuf(out, &f.kind, "val", "                        ", true);
            writeln!(out, "                    }}").ok();
            writeln!(out, "                    None => {{ crate::cbor::Encoder::new(&mut vbuf).encode_null()?; }}").ok();
            writeln!(out, "                }}").ok();
            writeln!(out, "                pairs.push(({key:?}, vbuf));").ok();
            writeln!(out, "            }}").ok();
        } else {
            let check = option_check(f);
            writeln!(out, "            if {check} {{").ok();
            writeln!(out, "                let mut vbuf = Vec::new();").ok();
            gen_encode_field_vbuf(out, f, "                ");
            writeln!(out, "                pairs.push(({key:?}, vbuf));").ok();
            writeln!(out, "            }}").ok();
        }
    }

    // Merge extras.
    writeln!(out, "            for (k, v) in &self.extra_cbor {{").ok();
    writeln!(out, "                pairs.push((k.as_str(), v.clone()));").ok();
    writeln!(out, "            }}").ok();
    writeln!(
        out,
        "            pairs.sort_by(|a, b| crate::cbor::cbor_key_cmp(a.0, b.0));"
    )
    .ok();
    writeln!(
        out,
        "            crate::cbor::Encoder::new(&mut *buf).encode_map_header(pairs.len() as u64)?;"
    )
    .ok();
    writeln!(out, "            for (k, v) in &pairs {{").ok();
    writeln!(
        out,
        "                crate::cbor::Encoder::new(&mut *buf).encode_text(k)?;"
    )
    .ok();
    writeln!(out, "                buf.extend_from_slice(v);").ok();
    writeln!(out, "            }}").ok();

    writeln!(out, "        }}").ok();
    writeln!(out, "        Ok(())").ok();
    writeln!(out, "    }}").ok();
}

fn gen_from_cbor(out: &mut String, type_name: &str, fields: &[CborField], type_nsid: Option<&str>) {
    // from_cbor: convenience wrapper
    writeln!(
        out,
        "    pub fn from_cbor(data: &[u8]) -> Result<Self, crate::cbor::CborError> {{"
    )
    .ok();
    writeln!(
        out,
        "        let mut decoder = crate::cbor::Decoder::new(data);"
    )
    .ok();
    writeln!(
        out,
        "        let result = Self::decode_cbor(&mut decoder)?;"
    )
    .ok();
    writeln!(out, "        if !decoder.is_empty() {{").ok();
    writeln!(
        out,
        "            return Err(crate::cbor::CborError::InvalidCbor(\"trailing data\".into()));"
    )
    .ok();
    writeln!(out, "        }}").ok();
    writeln!(out, "        Ok(result)").ok();
    writeln!(out, "    }}").ok();
    out.push('\n');

    // decode_cbor
    writeln!(out, "    pub fn decode_cbor(decoder: &mut crate::cbor::Decoder) -> Result<Self, crate::cbor::CborError> {{").ok();
    gen_decode_struct_body(out, type_name, fields, type_nsid, true);
    writeln!(out, "    }}").ok();
    out.push('\n');
    // Nested values have already passed the decoder's canonical-form, depth,
    // length, and duplicate-key checks. Consume them without encoding and
    // parsing them again; retain the same typed field validation below.
    // Root-only types have no nested value callers.
    writeln!(out, "    #[allow(dead_code)]").ok();
    writeln!(out, "    pub(crate) fn from_cbor_value(val: crate::cbor::Value<'_>) -> Result<Self, crate::cbor::CborError> {{").ok();
    writeln!(out, "        let entries = match val {{").ok();
    writeln!(
        out,
        "            crate::cbor::Value::Map(entries) => entries,"
    )
    .ok();
    writeln!(
        out,
        "            _ => return Err(crate::cbor::CborError::InvalidCbor(\"expected map\".into())),"
    )
    .ok();
    writeln!(out, "        }};").ok();
    out.push('\n');

    gen_decode_struct_body(out, type_name, fields, type_nsid, false);
    writeln!(out, "    }}").ok();
}

/// Both entry paths use the same field conversion and required-field rules.
/// Streamed struct fields decode directly from the shared bounded decoder;
/// generic values (including array elements) consume their existing map.
fn gen_decode_struct_body(
    out: &mut String,
    type_name: &str,
    fields: &[CborField],
    type_nsid: Option<&str>,
    streamed: bool,
) {
    let mut cbor_fields: Vec<&CborField> =
        fields.iter().filter(|f| !is_json_only(&f.kind)).collect();
    cbor_fields.sort_by(|a, b| cbor_key_cmp(&a.json_name, &b.json_name));

    // Declare variables for each field.
    for f in &cbor_fields {
        let clean_var = clean_field_name(&f.rust_field);
        if f.rust_type.starts_with("Vec<") {
            writeln!(
                out,
                "        let mut field_{clean_var}: {} = Vec::new();",
                f.rust_type
            )
            .ok();
        } else if f.rust_type.starts_with("Option<") {
            writeln!(
                out,
                "        let mut field_{clean_var}: {} = None;",
                f.rust_type
            )
            .ok();
        } else {
            writeln!(
                out,
                "        let mut field_{clean_var}: Option<{}> = None;",
                f.rust_type
            )
            .ok();
        }
    }
    writeln!(
        out,
        "        let mut extra_cbor: Vec<(String, Vec<u8>)> = Vec::new();"
    )
    .ok();
    out.push('\n');

    if streamed {
        writeln!(out, "        let mut entries = decoder.map_entries()?;").ok();
        for f in &cbor_fields {
            let mut encoded = Vec::new();
            shrike::cbor::Encoder::new(&mut encoded)
                .encode_text(&f.json_name)
                .map_err(|_| ())
                .ok();
            let literal = encoded
                .iter()
                .map(|b| format!("\\x{b:02x}"))
                .collect::<String>();
            let clean_var = clean_field_name(&f.rust_field);
            writeln!(
                out,
                "        entries.try_field(b\"{literal}\", |decoder| {{"
            )
            .ok();
            if f.nullable {
                writeln!(out, "            if !decoder.consume_null_checked()? {{").ok();
                gen_decode_field_streamed(out, f, &clean_var, "                ");
                writeln!(out, "            }}").ok();
            } else {
                gen_decode_field_streamed(out, f, &clean_var, "            ");
            }
            writeln!(out, "            Ok(())\n        }})?;").ok();
        }
        writeln!(
            out,
            "        while let Some(result) = entries.next_raw(|key, decoder| {{"
        )
        .ok();
        writeln!(out, "            match key {{").ok();
        for f in &cbor_fields {
            let clean_var = clean_field_name(&f.rust_field);
            writeln!(out, "                b{:?} => {{", f.json_name).ok();
            if f.nullable {
                writeln!(
                    out,
                    "                    if !decoder.consume_null_checked()? {{"
                )
                .ok();
                gen_decode_field_streamed(out, f, &clean_var, "                        ");
                writeln!(out, "                    }}").ok();
            } else {
                gen_decode_field_streamed(out, f, &clean_var, "                    ");
            }
            writeln!(out, "                }}").ok();
        }
        writeln!(out, "                _ => {{").ok();
        writeln!(
            out,
            "                    let key = crate::cbor::decode::str_from_utf8_cbor(key)?;"
        )
        .ok();
        writeln!(out, "                    let start = decoder.position();").ok();
        writeln!(out, "                    decoder.skip_value()?;").ok();
        writeln!(
            out,
            "                    extra_cbor.push((key.to_owned(), decoder.raw_input()[start..decoder.position()].to_vec()));"
        )
        .ok();
        writeln!(out, "                }}").ok();
        writeln!(out, "            }}").ok();
        writeln!(out, "            Ok(())").ok();
        writeln!(out, "        }}) {{ result?; }}").ok();
    } else {
        writeln!(out, "        for (key, value) in entries {{").ok();
        writeln!(out, "            match key {{").ok();

        for f in &cbor_fields {
            let key = &f.json_name;
            let clean_var = clean_field_name(&f.rust_field);
            writeln!(out, "                {key:?} => {{").ok();
            if f.nullable {
                // A nullable field carries either the value or CBOR null; null
                // leaves the Option as None rather than erroring on type mismatch.
                writeln!(
                    out,
                    "                    if !matches!(value, crate::cbor::Value::Null) {{"
                )
                .ok();
                gen_decode_field(out, f, &clean_var, "                        ");
                writeln!(out, "                    }}").ok();
            } else {
                gen_decode_field(out, f, &clean_var, "                    ");
            }
            writeln!(out, "                }}").ok();
        }

        // Unknown keys go to extra_cbor.
        writeln!(out, "                _ => {{").ok();
        writeln!(
            out,
            "                    let raw = crate::cbor::encode_value(&value)?;"
        )
        .ok();
        writeln!(
            out,
            "                    extra_cbor.push((key.to_string(), raw));"
        )
        .ok();
        writeln!(out, "                }}").ok();
        writeln!(out, "            }}").ok();
        writeln!(out, "        }}").ok();
    }
    out.push('\n');

    // Build the struct, verifying required fields.
    writeln!(out, "        Ok({type_name} {{").ok();
    for f in fields {
        let rust_field = &f.rust_field;
        if is_json_only(&f.kind) {
            // JSON-only fields get their default value.
            writeln!(out, "            {rust_field}: Default::default(),").ok();
            continue;
        }
        let clean_var = clean_field_name(&f.rust_field);
        if f.rust_type.starts_with("Vec<") || f.rust_type.starts_with("Option<") {
            writeln!(out, "            {rust_field}: field_{clean_var},").ok();
        } else if f.json_name == "$type" && type_nsid.is_some() {
            // Synthetic record $type: default to the record NSID when absent
            // (tolerant decode), rather than erroring on a missing field.
            let nsid = type_nsid.unwrap_or_default();
            writeln!(out, "            {rust_field}: field_{clean_var}.unwrap_or_else(|| {nsid:?}.to_string()),").ok();
        } else {
            // Required field -- must be present.
            let key = &f.json_name;
            writeln!(out, "            {rust_field}: field_{clean_var}.ok_or_else(|| crate::cbor::CborError::InvalidCbor(\"missing required field '{key}'\".into()))?,").ok();
        }
    }
    writeln!(out, "            extra: std::collections::HashMap::new(),").ok();
    writeln!(out, "            extra_cbor,").ok();
    writeln!(out, "        }})").ok();
}

// ─── Encoding helpers ──────────────────────────────────────────────

/// Generate code to encode a field value using fresh `Encoder::new(&mut *buf)` calls.
/// The `buf` variable must be a `&mut Vec<u8>` in scope.
fn gen_encode_field(out: &mut String, f: &CborField, indent: &str) {
    let access = format!("self.{}", f.rust_field);

    if f.rust_type.starts_with("Option<") && !f.required {
        // We're inside an `if self.field.is_some()` check already.
        writeln!(out, "{indent}if let Some(ref val) = {access} {{").ok();
        gen_encode_value(out, &f.kind, "val", &format!("{indent}    "), true);
        writeln!(out, "{indent}}}").ok();
        return;
    }
    gen_encode_value(out, &f.kind, &access, indent, false);
}

fn gen_encode_value(out: &mut String, kind: &FieldKind, access: &str, indent: &str, is_ref: bool) {
    match kind {
        FieldKind::Text => {
            if is_ref {
                writeln!(
                    out,
                    "{indent}crate::cbor::Encoder::new(&mut *buf).encode_text({access})?;"
                )
                .ok();
            } else {
                writeln!(
                    out,
                    "{indent}crate::cbor::Encoder::new(&mut *buf).encode_text(&{access})?;"
                )
                .ok();
            }
        }
        FieldKind::SyntaxText(ty) => {
            if syntax_has_as_str(ty) {
                writeln!(
                    out,
                    "{indent}crate::cbor::Encoder::new(&mut *buf).encode_text({access}.as_str())?;"
                )
                .ok();
            } else if ty == "crate::syntax::Tid" {
                writeln!(
                    out,
                    "{indent}{{ buf.push(0x6d); buf.extend_from_slice(&{access}.to_ascii()); }}"
                )
                .ok();
            } else {
                writeln!(out, "{indent}{{ let __s = {access}.to_string(); crate::cbor::Encoder::new(&mut *buf).encode_text(&__s)?; }}").ok();
            }
        }
        FieldKind::Integer => {
            if is_ref {
                writeln!(
                    out,
                    "{indent}crate::cbor::Encoder::new(&mut *buf).encode_i64(*{access})?;"
                )
                .ok();
            } else {
                writeln!(
                    out,
                    "{indent}crate::cbor::Encoder::new(&mut *buf).encode_i64({access})?;"
                )
                .ok();
            }
        }
        FieldKind::Bool => {
            if is_ref {
                writeln!(
                    out,
                    "{indent}crate::cbor::Encoder::new(&mut *buf).encode_bool(*{access})?;"
                )
                .ok();
            } else {
                writeln!(
                    out,
                    "{indent}crate::cbor::Encoder::new(&mut *buf).encode_bool({access})?;"
                )
                .ok();
            }
        }
        FieldKind::Bytes => {
            // bytes is a DAG-CBOR byte string (major type 2), not text.
            writeln!(out, "{indent}{access}.encode_cbor(buf)?;").ok();
        }
        FieldKind::CidLink => {
            writeln!(out, "{indent}let cid = {access}.link.parse::<crate::cbor::Cid>().map_err(|e| crate::cbor::CborError::InvalidCbor(format!(\"invalid CID: {{e}}\")))?;").ok();
            writeln!(
                out,
                "{indent}crate::cbor::Encoder::new(&mut *buf).encode_cid(&cid)?;"
            )
            .ok();
        }
        FieldKind::Blob | FieldKind::Struct | FieldKind::Union => {
            writeln!(out, "{indent}{access}.encode_cbor(buf)?;").ok();
        }
        FieldKind::Array {
            inner: inner_kind, ..
        } => {
            if is_ref {
                writeln!(out, "{indent}crate::cbor::Encoder::new(&mut *buf).encode_array_header({access}.len() as u64)?;").ok();
                writeln!(out, "{indent}for item in {access}.iter() {{").ok();
            } else {
                writeln!(out, "{indent}crate::cbor::Encoder::new(&mut *buf).encode_array_header({access}.len() as u64)?;").ok();
                writeln!(out, "{indent}for item in &{access} {{").ok();
            }
            gen_encode_array_item(out, inner_kind, "item", &format!("{indent}    "));
            writeln!(out, "{indent}}}").ok();
        }
        FieldKind::JsonValue => {}
    }
}

fn gen_encode_array_item(out: &mut String, kind: &FieldKind, access: &str, indent: &str) {
    match kind {
        FieldKind::Text => {
            writeln!(
                out,
                "{indent}crate::cbor::Encoder::new(&mut *buf).encode_text({access})?;"
            )
            .ok();
        }
        FieldKind::SyntaxText(ty) => {
            if syntax_has_as_str(ty) {
                writeln!(
                    out,
                    "{indent}crate::cbor::Encoder::new(&mut *buf).encode_text({access}.as_str())?;"
                )
                .ok();
            } else if ty == "crate::syntax::Tid" {
                writeln!(
                    out,
                    "{indent}{{ buf.push(0x6d); buf.extend_from_slice(&{access}.to_ascii()); }}"
                )
                .ok();
            } else {
                writeln!(out, "{indent}{{ let __s = {access}.to_string(); crate::cbor::Encoder::new(&mut *buf).encode_text(&__s)?; }}").ok();
            }
        }
        FieldKind::Integer => {
            writeln!(
                out,
                "{indent}crate::cbor::Encoder::new(&mut *buf).encode_i64(*{access})?;"
            )
            .ok();
        }
        FieldKind::Bool => {
            writeln!(
                out,
                "{indent}crate::cbor::Encoder::new(&mut *buf).encode_bool(*{access})?;"
            )
            .ok();
        }
        FieldKind::CidLink => {
            writeln!(out, "{indent}let cid = {access}.link.parse::<crate::cbor::Cid>().map_err(|e| crate::cbor::CborError::InvalidCbor(format!(\"invalid CID: {{e}}\")))?;").ok();
            writeln!(
                out,
                "{indent}crate::cbor::Encoder::new(&mut *buf).encode_cid(&cid)?;"
            )
            .ok();
        }
        FieldKind::Blob | FieldKind::Struct | FieldKind::Union => {
            writeln!(out, "{indent}{access}.encode_cbor(buf)?;").ok();
        }
        FieldKind::Bytes => {
            writeln!(out, "{indent}{access}.encode_cbor(buf)?;").ok();
        }
        FieldKind::Array { inner, .. } => {
            writeln!(out, "{indent}crate::cbor::Encoder::new(&mut *buf).encode_array_header({access}.len() as u64)?;").ok();
            writeln!(out, "{indent}for inner_item in {access} {{").ok();
            gen_encode_array_item(out, inner, "inner_item", &format!("{indent}    "));
            writeln!(out, "{indent}}}").ok();
        }
        FieldKind::JsonValue => {}
    }
}

/// Generate code to encode a field value into `vbuf: Vec<u8>` (slow path).
fn gen_encode_field_vbuf(out: &mut String, f: &CborField, indent: &str) {
    let access = format!("self.{}", f.rust_field);

    if f.rust_type.starts_with("Option<") && !f.required {
        writeln!(out, "{indent}if let Some(ref val) = {access} {{").ok();
        gen_encode_value_vbuf(out, &f.kind, "val", &format!("{indent}    "), true);
        writeln!(out, "{indent}}}").ok();
        return;
    }
    gen_encode_value_vbuf(out, &f.kind, &access, indent, false);
}

fn gen_encode_value_vbuf(
    out: &mut String,
    kind: &FieldKind,
    access: &str,
    indent: &str,
    is_ref: bool,
) {
    match kind {
        FieldKind::Text => {
            if is_ref {
                writeln!(
                    out,
                    "{indent}crate::cbor::Encoder::new(&mut vbuf).encode_text({access})?;"
                )
                .ok();
            } else {
                writeln!(
                    out,
                    "{indent}crate::cbor::Encoder::new(&mut vbuf).encode_text(&{access})?;"
                )
                .ok();
            }
        }
        FieldKind::SyntaxText(ty) => {
            if syntax_has_as_str(ty) {
                writeln!(
                    out,
                    "{indent}crate::cbor::Encoder::new(&mut vbuf).encode_text({access}.as_str())?;"
                )
                .ok();
            } else if ty == "crate::syntax::Tid" {
                writeln!(
                    out,
                    "{indent}{{ vbuf.push(0x6d); vbuf.extend_from_slice(&{access}.to_ascii()); }}"
                )
                .ok();
            } else {
                writeln!(out, "{indent}{{ let __s = {access}.to_string(); crate::cbor::Encoder::new(&mut vbuf).encode_text(&__s)?; }}").ok();
            }
        }
        FieldKind::Integer => {
            if is_ref {
                writeln!(
                    out,
                    "{indent}crate::cbor::Encoder::new(&mut vbuf).encode_i64(*{access})?;"
                )
                .ok();
            } else {
                writeln!(
                    out,
                    "{indent}crate::cbor::Encoder::new(&mut vbuf).encode_i64({access})?;"
                )
                .ok();
            }
        }
        FieldKind::Bool => {
            if is_ref {
                writeln!(
                    out,
                    "{indent}crate::cbor::Encoder::new(&mut vbuf).encode_bool(*{access})?;"
                )
                .ok();
            } else {
                writeln!(
                    out,
                    "{indent}crate::cbor::Encoder::new(&mut vbuf).encode_bool({access})?;"
                )
                .ok();
            }
        }
        FieldKind::Bytes => {
            writeln!(out, "{indent}{access}.encode_cbor(&mut vbuf)?;").ok();
        }
        FieldKind::CidLink => {
            writeln!(out, "{indent}let cid = {access}.link.parse::<crate::cbor::Cid>().map_err(|e| crate::cbor::CborError::InvalidCbor(format!(\"invalid CID: {{e}}\")))?;").ok();
            writeln!(
                out,
                "{indent}crate::cbor::Encoder::new(&mut vbuf).encode_cid(&cid)?;"
            )
            .ok();
        }
        FieldKind::Blob | FieldKind::Struct | FieldKind::Union => {
            writeln!(out, "{indent}{access}.encode_cbor(&mut vbuf)?;").ok();
        }
        FieldKind::Array {
            inner: inner_kind, ..
        } => {
            if is_ref {
                writeln!(out, "{indent}crate::cbor::Encoder::new(&mut vbuf).encode_array_header({access}.len() as u64)?;").ok();
                writeln!(out, "{indent}for item in {access}.iter() {{").ok();
            } else {
                writeln!(out, "{indent}crate::cbor::Encoder::new(&mut vbuf).encode_array_header({access}.len() as u64)?;").ok();
                writeln!(out, "{indent}for item in &{access} {{").ok();
            }
            gen_encode_array_item_vbuf(out, inner_kind, "item", &format!("{indent}    "));
            writeln!(out, "{indent}}}").ok();
        }
        FieldKind::JsonValue => {}
    }
}

fn gen_encode_array_item_vbuf(out: &mut String, kind: &FieldKind, access: &str, indent: &str) {
    match kind {
        FieldKind::Text => {
            writeln!(
                out,
                "{indent}crate::cbor::Encoder::new(&mut vbuf).encode_text({access})?;"
            )
            .ok();
        }
        FieldKind::SyntaxText(ty) => {
            if syntax_has_as_str(ty) {
                writeln!(
                    out,
                    "{indent}crate::cbor::Encoder::new(&mut vbuf).encode_text({access}.as_str())?;"
                )
                .ok();
            } else if ty == "crate::syntax::Tid" {
                writeln!(
                    out,
                    "{indent}{{ vbuf.push(0x6d); vbuf.extend_from_slice(&{access}.to_ascii()); }}"
                )
                .ok();
            } else {
                writeln!(out, "{indent}{{ let __s = {access}.to_string(); crate::cbor::Encoder::new(&mut vbuf).encode_text(&__s)?; }}").ok();
            }
        }
        FieldKind::Integer => {
            writeln!(
                out,
                "{indent}crate::cbor::Encoder::new(&mut vbuf).encode_i64(*{access})?;"
            )
            .ok();
        }
        FieldKind::Bool => {
            writeln!(
                out,
                "{indent}crate::cbor::Encoder::new(&mut vbuf).encode_bool(*{access})?;"
            )
            .ok();
        }
        FieldKind::CidLink => {
            writeln!(out, "{indent}let cid = {access}.link.parse::<crate::cbor::Cid>().map_err(|e| crate::cbor::CborError::InvalidCbor(format!(\"invalid CID: {{e}}\")))?;").ok();
            writeln!(
                out,
                "{indent}crate::cbor::Encoder::new(&mut vbuf).encode_cid(&cid)?;"
            )
            .ok();
        }
        FieldKind::Blob | FieldKind::Struct | FieldKind::Union => {
            writeln!(out, "{indent}{access}.encode_cbor(&mut vbuf)?;").ok();
        }
        FieldKind::Bytes => {
            writeln!(out, "{indent}{access}.encode_cbor(&mut vbuf)?;").ok();
        }
        FieldKind::Array { inner, .. } => {
            writeln!(out, "{indent}crate::cbor::Encoder::new(&mut vbuf).encode_array_header({access}.len() as u64)?;").ok();
            writeln!(out, "{indent}for inner_item in {access} {{").ok();
            gen_encode_array_item_vbuf(out, inner, "inner_item", &format!("{indent}    "));
            writeln!(out, "{indent}}}").ok();
        }
        FieldKind::JsonValue => {}
    }
}

// ─── Decoding helpers ──────────────────────────────────────────────

fn gen_decode_field_streamed(out: &mut String, f: &CborField, clean_var: &str, indent: &str) {
    let is_vec = f.rust_type.starts_with("Vec<");
    if is_vec {
        let inner_type = &f.rust_type[4..f.rust_type.len() - 1];
        let (inner_kind, classified_inner_type) = match &f.kind {
            FieldKind::Array { inner, inner_type } => (inner.as_ref(), inner_type.as_str()),
            _ => return,
        };
        let elem_ty = if inner_type.is_empty() {
            classified_inner_type
        } else {
            inner_type
        };
        writeln!(out, "{indent}let arr = decoder.array_len()?;").ok();
        writeln!(out, "{indent}let len = arr.len;").ok();
        writeln!(
            out,
            "{indent}field_{clean_var}.reserve(len.min(arr.decoder.remaining()));"
        )
        .ok();
        writeln!(out, "{indent}for _ in 0..len {{").ok();
        gen_decode_array_item_streamed(
            out,
            inner_kind,
            &format!("field_{clean_var}"),
            elem_ty,
            "arr.decoder",
            &format!("{indent}    "),
        );
        writeln!(out, "{indent}}}").ok();
    } else if let FieldKind::Array { inner, inner_type } = &f.kind {
        let array_type = f
            .rust_type
            .strip_prefix("Option<")
            .and_then(|ty| ty.strip_suffix('>'))
            .unwrap_or(&f.rust_type);
        writeln!(out, "{indent}let arr = decoder.array_len()?;").ok();
        writeln!(out, "{indent}let len = arr.len;").ok();
        writeln!(
            out,
            "{indent}let mut decoded: {array_type} = Vec::with_capacity(len.min(arr.decoder.remaining()));"
        )
        .ok();
        writeln!(out, "{indent}for _ in 0..len {{").ok();
        gen_decode_array_item_streamed(
            out,
            inner,
            "decoded",
            inner_type,
            "arr.decoder",
            &format!("{indent}    "),
        );
        writeln!(out, "{indent}}}").ok();
        writeln!(out, "{indent}field_{clean_var} = Some(decoded);").ok();
    } else {
        let inner_ty = f
            .rust_type
            .strip_prefix("Option<")
            .and_then(|ty| ty.strip_suffix('>'))
            .unwrap_or(&f.rust_type);
        match &f.kind {
            FieldKind::Text => {
                writeln!(
                    out,
                    "{indent}field_{clean_var} = Some(decoder.text()?.to_owned());"
                )
                .ok();
            }
            FieldKind::SyntaxText(ty) => {
                writeln!(
                    out,
                    "{indent}field_{clean_var} = Some({ty}::try_from(decoder.text()?).map_err(|e| crate::cbor::CborError::InvalidCbor(e.to_string()))?);"
                )
                .ok();
            }
            FieldKind::Integer => {
                writeln!(out, "{indent}field_{clean_var} = Some(decoder.i64()?);").ok();
            }
            FieldKind::Bool => {
                writeln!(out, "{indent}field_{clean_var} = Some(decoder.bool()?);").ok();
            }
            FieldKind::Bytes => {
                writeln!(
                    out,
                    "{indent}field_{clean_var} = Some(crate::api::Bytes(decoder.bytes()?.to_vec()));"
                )
                .ok();
            }
            FieldKind::CidLink => {
                writeln!(
                    out,
                    "{indent}field_{clean_var} = Some(crate::api::CidLink {{ link: decoder.cid()?.to_multibase_string() }});"
                )
                .ok();
            }
            FieldKind::Struct | FieldKind::Blob | FieldKind::Union => {
                writeln!(
                    out,
                    "{indent}field_{clean_var} = Some({inner_ty}::decode_cbor(decoder)?);"
                )
                .ok();
            }
            FieldKind::Array { .. } | FieldKind::JsonValue => {}
        }
    }
}

fn gen_decode_array_item_streamed(
    out: &mut String,
    kind: &FieldKind,
    target: &str,
    inner_type: &str,
    dec: &str,
    indent: &str,
) {
    match kind {
        FieldKind::Text => {
            writeln!(out, "{indent}{target}.push({dec}.text()?.to_owned());").ok();
        }
        FieldKind::SyntaxText(ty) => {
            writeln!(
                out,
                "{indent}{target}.push({ty}::try_from({dec}.text()?).map_err(|e| crate::cbor::CborError::InvalidCbor(e.to_string()))?);"
            )
            .ok();
        }
        FieldKind::Integer => {
            writeln!(out, "{indent}{target}.push({dec}.i64()?);").ok();
        }
        FieldKind::Bool => {
            writeln!(out, "{indent}{target}.push({dec}.bool()?);").ok();
        }
        FieldKind::Bytes => {
            writeln!(
                out,
                "{indent}{target}.push(crate::api::Bytes({dec}.bytes()?.to_vec()));"
            )
            .ok();
        }
        FieldKind::CidLink => {
            writeln!(
                out,
                "{indent}{target}.push(crate::api::CidLink {{ link: {dec}.cid()?.to_multibase_string() }});"
            )
            .ok();
        }
        FieldKind::Struct | FieldKind::Blob | FieldKind::Union => {
            writeln!(
                out,
                "{indent}{target}.push({inner_type}::decode_cbor({dec})?);"
            )
            .ok();
        }
        FieldKind::Array { .. } | FieldKind::JsonValue => {}
    }
}

fn gen_decode_field(out: &mut String, f: &CborField, clean_var: &str, indent: &str) {
    let is_vec = f.rust_type.starts_with("Vec<");

    if is_vec {
        gen_decode_vec(out, f, clean_var, indent);
    } else if let FieldKind::Array { inner, inner_type } = &f.kind {
        let array_type = f
            .rust_type
            .strip_prefix("Option<")
            .and_then(|ty| ty.strip_suffix('>'))
            .unwrap_or(&f.rust_type);
        gen_decode_array_alias(out, inner, inner_type, clean_var, array_type, indent);
    } else if f.rust_type.starts_with("Option<") {
        // Inner type for Option<T>
        let inner_type = &f.rust_type[7..f.rust_type.len() - 1];
        gen_decode_single(out, &f.kind, clean_var, inner_type, indent, true);
    } else {
        gen_decode_single(out, &f.kind, clean_var, &f.rust_type, indent, false);
    }
}

fn gen_decode_single(
    out: &mut String,
    kind: &FieldKind,
    var: &str,
    rust_type: &str,
    indent: &str,
    _is_option: bool,
) {
    // All fields are stored as Option during decode, so always assign with Some().
    let assign_pre = format!("field_{var} = Some(");
    let assign_post = ");";

    match kind {
        FieldKind::Text => {
            writeln!(out, "{indent}if let crate::cbor::Value::Text(s) = value {{").ok();
            writeln!(out, "{indent}    {assign_pre}s.to_string(){assign_post}").ok();
            writeln!(out, "{indent}}} else {{").ok();
            writeln!(out, "{indent}    return Err(crate::cbor::CborError::InvalidCbor(\"expected text\".into()));").ok();
            writeln!(out, "{indent}}}").ok();
        }
        FieldKind::SyntaxText(ty) => {
            writeln!(out, "{indent}if let crate::cbor::Value::Text(s) = value {{").ok();
            writeln!(out, "{indent}    {assign_pre}{ty}::try_from(s).map_err(|e| crate::cbor::CborError::InvalidCbor(e.to_string()))?{assign_post}").ok();
            writeln!(out, "{indent}}} else {{").ok();
            writeln!(out, "{indent}    return Err(crate::cbor::CborError::InvalidCbor(\"expected text\".into()));").ok();
            writeln!(out, "{indent}}}").ok();
        }
        FieldKind::Integer => {
            writeln!(out, "{indent}match value {{").ok();
            writeln!(out, "{indent}    crate::cbor::Value::Unsigned(n) => {{ {assign_pre}i64::try_from(n).map_err(|_| crate::cbor::CborError::InvalidCbor(\"integer out of i64 range\".into()))?{assign_post} }}").ok();
            writeln!(
                out,
                "{indent}    crate::cbor::Value::Signed(n) => {{ {assign_pre}n{assign_post} }}"
            )
            .ok();
            writeln!(out, "{indent}    _ => return Err(crate::cbor::CborError::InvalidCbor(\"expected integer\".into())),").ok();
            writeln!(out, "{indent}}}").ok();
        }
        FieldKind::Bool => {
            writeln!(out, "{indent}if let crate::cbor::Value::Bool(b) = value {{").ok();
            writeln!(out, "{indent}    {assign_pre}b{assign_post}").ok();
            writeln!(out, "{indent}}} else {{").ok();
            writeln!(out, "{indent}    return Err(crate::cbor::CborError::InvalidCbor(\"expected bool\".into()));").ok();
            writeln!(out, "{indent}}}").ok();
        }
        FieldKind::Bytes => {
            writeln!(
                out,
                "{indent}if let crate::cbor::Value::Bytes(b) = value {{"
            )
            .ok();
            writeln!(
                out,
                "{indent}    {assign_pre}crate::api::Bytes(b.to_vec()){assign_post}"
            )
            .ok();
            writeln!(out, "{indent}}} else {{").ok();
            writeln!(out, "{indent}    return Err(crate::cbor::CborError::InvalidCbor(\"expected byte string for bytes field\".into()));").ok();
            writeln!(out, "{indent}}}").ok();
        }
        FieldKind::CidLink => {
            writeln!(out, "{indent}if let crate::cbor::Value::Cid(c) = value {{").ok();
            writeln!(
                out,
                "{indent}    {assign_pre}crate::api::CidLink {{ link: c.to_string() }}{assign_post}"
            )
            .ok();
            writeln!(out, "{indent}}} else {{").ok();
            writeln!(out, "{indent}    return Err(crate::cbor::CborError::InvalidCbor(\"expected CID\".into()));").ok();
            writeln!(out, "{indent}}}").ok();
        }
        FieldKind::Struct => {
            writeln!(
                out,
                "{indent}{assign_pre}{rust_type}::from_cbor_value(value)?{assign_post}"
            )
            .ok();
        }
        FieldKind::Blob | FieldKind::Union => {
            writeln!(out, "{indent}let raw = crate::cbor::encode_value(&value)?;").ok();
            writeln!(
                out,
                "{indent}let mut dec = crate::cbor::Decoder::new(&raw);"
            )
            .ok();
            writeln!(
                out,
                "{indent}{assign_pre}{rust_type}::decode_cbor(&mut dec)?{assign_post}"
            )
            .ok();
        }
        FieldKind::Array { .. } => {
            // Arrays are handled by gen_decode_vec, shouldn't reach here.
        }
        FieldKind::JsonValue => {}
    }
}

fn gen_decode_vec(out: &mut String, f: &CborField, var: &str, indent: &str) {
    // Extract inner type from Vec<T>.
    let inner_type = &f.rust_type[4..f.rust_type.len() - 1];
    let (inner_kind, classified_inner_type) = match &f.kind {
        FieldKind::Array { inner, inner_type } => (inner.as_ref(), inner_type.as_str()),
        _ => return,
    };
    let inner_type = if inner_type.is_empty() {
        classified_inner_type
    } else {
        inner_type
    };

    writeln!(
        out,
        "{indent}if let crate::cbor::Value::Array(items) = value {{"
    )
    .ok();
    writeln!(out, "{indent}    for item in items {{").ok();
    gen_decode_array_item(
        out,
        inner_kind,
        &format!("field_{var}"),
        inner_type,
        &format!("{indent}        "),
    );
    writeln!(out, "{indent}    }}").ok();
    writeln!(out, "{indent}}} else {{").ok();
    writeln!(
        out,
        "{indent}    return Err(crate::cbor::CborError::InvalidCbor(\"expected array\".into()));"
    )
    .ok();
    writeln!(out, "{indent}}}").ok();
}

fn gen_decode_array_alias(
    out: &mut String,
    inner_kind: &FieldKind,
    inner_type: &str,
    var: &str,
    array_type: &str,
    indent: &str,
) {
    writeln!(
        out,
        "{indent}if let crate::cbor::Value::Array(items) = value {{"
    )
    .ok();
    writeln!(
        out,
        "{indent}    let mut decoded: {array_type} = Vec::new();"
    )
    .ok();
    writeln!(out, "{indent}    for item in items {{").ok();
    gen_decode_array_item(
        out,
        inner_kind,
        "decoded",
        inner_type,
        &format!("{indent}        "),
    );
    writeln!(out, "{indent}    }}").ok();
    writeln!(out, "{indent}    field_{var} = Some(decoded);").ok();
    writeln!(out, "{indent}}} else {{").ok();
    writeln!(
        out,
        "{indent}    return Err(crate::cbor::CborError::InvalidCbor(\"expected array\".into()));"
    )
    .ok();
    writeln!(out, "{indent}}}").ok();
}

fn gen_decode_array_item(
    out: &mut String,
    kind: &FieldKind,
    target: &str,
    inner_type: &str,
    indent: &str,
) {
    match kind {
        FieldKind::Text => {
            writeln!(out, "{indent}if let crate::cbor::Value::Text(s) = item {{").ok();
            writeln!(out, "{indent}    {target}.push(s.to_string());").ok();
            writeln!(out, "{indent}}} else {{").ok();
            writeln!(out, "{indent}    return Err(crate::cbor::CborError::InvalidCbor(\"expected text in array\".into()));").ok();
            writeln!(out, "{indent}}}").ok();
        }
        FieldKind::SyntaxText(ty) => {
            writeln!(out, "{indent}if let crate::cbor::Value::Text(s) = item {{").ok();
            writeln!(out, "{indent}    {target}.push({ty}::try_from(s).map_err(|e| crate::cbor::CborError::InvalidCbor(e.to_string()))?);").ok();
            writeln!(out, "{indent}}} else {{").ok();
            writeln!(out, "{indent}    return Err(crate::cbor::CborError::InvalidCbor(\"expected text in array\".into()));").ok();
            writeln!(out, "{indent}}}").ok();
        }
        FieldKind::Integer => {
            writeln!(out, "{indent}match item {{").ok();
            writeln!(
                out,
                "{indent}    crate::cbor::Value::Unsigned(n) => {target}.push(i64::try_from(n).map_err(|_| crate::cbor::CborError::InvalidCbor(\"integer out of i64 range\".into()))?),"
            )
            .ok();
            writeln!(
                out,
                "{indent}    crate::cbor::Value::Signed(n) => {target}.push(n),"
            )
            .ok();
            writeln!(out, "{indent}    _ => return Err(crate::cbor::CborError::InvalidCbor(\"expected integer in array\".into())),").ok();
            writeln!(out, "{indent}}}").ok();
        }
        FieldKind::Bool => {
            writeln!(out, "{indent}if let crate::cbor::Value::Bool(b) = item {{").ok();
            writeln!(out, "{indent}    {target}.push(b);").ok();
            writeln!(out, "{indent}}} else {{").ok();
            writeln!(out, "{indent}    return Err(crate::cbor::CborError::InvalidCbor(\"expected bool in array\".into()));").ok();
            writeln!(out, "{indent}}}").ok();
        }
        FieldKind::CidLink => {
            writeln!(out, "{indent}if let crate::cbor::Value::Cid(c) = item {{").ok();
            writeln!(
                out,
                "{indent}    {target}.push(crate::api::CidLink {{ link: c.to_string() }});"
            )
            .ok();
            writeln!(out, "{indent}}} else {{").ok();
            writeln!(out, "{indent}    return Err(crate::cbor::CborError::InvalidCbor(\"expected CID in array\".into()));").ok();
            writeln!(out, "{indent}}}").ok();
        }
        FieldKind::Struct => {
            writeln!(
                out,
                "{indent}{target}.push({inner_type}::from_cbor_value(item)?);"
            )
            .ok();
        }
        FieldKind::Blob | FieldKind::Union => {
            writeln!(out, "{indent}let raw = crate::cbor::encode_value(&item)?;").ok();
            writeln!(
                out,
                "{indent}let mut dec = crate::cbor::Decoder::new(&raw);"
            )
            .ok();
            writeln!(
                out,
                "{indent}{target}.push({inner_type}::decode_cbor(&mut dec)?);"
            )
            .ok();
        }
        FieldKind::Bytes => {
            writeln!(out, "{indent}if let crate::cbor::Value::Bytes(b) = item {{").ok();
            writeln!(
                out,
                "{indent}    {target}.push(crate::api::Bytes(b.to_vec()));"
            )
            .ok();
            writeln!(out, "{indent}}} else {{").ok();
            writeln!(out, "{indent}    return Err(crate::cbor::CborError::InvalidCbor(\"expected byte string in array\".into()));").ok();
            writeln!(out, "{indent}}}").ok();
        }
        FieldKind::Array { .. } | FieldKind::JsonValue => {}
    }
}

// ─── Field classification ──────────────────────────────────────────

/// Classify a field's CBOR encoding kind based on the field schema and context.
///
/// For `Ref` fields, this resolves the target def to determine whether it's a
/// string/integer type alias (encoded as text/integer) vs a struct (encoded as map).
fn classify_field(ctx: &GenContext<'_>, field: &FieldSchema, rust_type: &str) -> FieldKind {
    match field {
        FieldSchema::String { format, .. } => match format.as_deref() {
            Some("datetime") => FieldKind::SyntaxText("crate::syntax::Datetime".into()),
            Some("did") => FieldKind::SyntaxText("crate::syntax::Did".into()),
            Some("handle") => FieldKind::SyntaxText("crate::syntax::Handle".into()),
            Some("at-uri") => FieldKind::SyntaxText("crate::syntax::AtUri".into()),
            Some("space-ref") => FieldKind::SyntaxText("crate::syntax::SpaceRef".into()),
            Some("nsid") => FieldKind::SyntaxText("crate::syntax::Nsid".into()),
            Some("tid") => FieldKind::SyntaxText("crate::syntax::Tid".into()),
            Some("language") => FieldKind::SyntaxText("crate::syntax::Language".into()),
            Some("record-key") => FieldKind::SyntaxText("crate::syntax::RecordKey".into()),
            Some("at-identifier") => FieldKind::SyntaxText("crate::syntax::AtIdentifier".into()),
            _ => FieldKind::Text,
        },
        FieldSchema::Integer { .. } => FieldKind::Integer,
        FieldSchema::Boolean { .. } => FieldKind::Bool,
        FieldSchema::Bytes { .. } => FieldKind::Bytes,
        FieldSchema::CidLink { .. } => FieldKind::CidLink,
        FieldSchema::Blob { .. } => FieldKind::Blob,
        FieldSchema::Unknown { .. } => FieldKind::JsonValue,
        FieldSchema::Object(_) => FieldKind::JsonValue,
        FieldSchema::Ref { reference, .. } => classify_ref(ctx, reference, rust_type),
        FieldSchema::Array { items, .. } => {
            let inner_type = rust_type
                .strip_prefix("Vec<")
                .and_then(|ty| ty.strip_suffix('>'))
                .unwrap_or("serde_json::Value")
                .to_string();
            let inner = classify_field(ctx, items, &inner_type);
            FieldKind::Array {
                inner: Box::new(inner),
                inner_type,
            }
        }
        FieldSchema::Union { .. } => FieldKind::Union,
    }
}

/// Classify a $ref to determine if the target is a text alias, integer alias,
/// blob, CID link, or a full struct.
fn classify_ref(ctx: &GenContext<'_>, reference: &str, _rust_type: &str) -> FieldKind {
    let (target_nsid, def_name) = shrike::lexicon::split_ref(&ctx.schema.id, reference);

    // Look up the target def.
    if let Some(schema) = ctx.schemas.get(&target_nsid)
        && let Some(def) = schema.defs.get(def_name)
    {
        return match def {
            shrike::lexicon::Def::StringDef(_) => FieldKind::Text,
            shrike::lexicon::Def::IntegerDef(_) => FieldKind::Integer,
            shrike::lexicon::Def::BooleanDef(_) => FieldKind::Bool,
            shrike::lexicon::Def::BytesDef(_) => FieldKind::Bytes,
            shrike::lexicon::Def::ArrayDef(array) => {
                let alias_name = util::type_name(&target_nsid, def_name);
                let caller_module = ctx
                    .cfg
                    .find_package(&target_nsid)
                    .map(|package| format!("crate::{}", package.module))
                    .unwrap_or_default();
                let target_ctx = GenContext {
                    schema,
                    cfg: ctx.cfg,
                    schemas: ctx.schemas,
                    caller_module: &caller_module,
                };
                let inner_type = match &array.items {
                    FieldSchema::Union { .. } => format!("{alias_name}Item"),
                    items => crate::gen_struct::resolve_field_type(
                        &target_ctx,
                        &alias_name,
                        "item",
                        items,
                        true,
                    )
                    .map(|(ty, _)| ty)
                    .unwrap_or_else(|_| "serde_json::Value".to_string()),
                };
                let inner_type = if target_nsid == ctx.schema.id
                    || inner_type.starts_with("crate::")
                    || matches!(
                        inner_type.as_str(),
                        "String" | "i64" | "bool" | "serde_json::Value"
                    ) {
                    inner_type
                } else {
                    format!("{caller_module}::{inner_type}")
                };
                FieldKind::Array {
                    inner: Box::new(classify_field(&target_ctx, &array.items, &inner_type)),
                    inner_type,
                }
            }
            _ => FieldKind::Struct,
        };
    }
    // Fallback: treat as struct.
    FieldKind::Struct
}

/// Returns true if the given syntax type has an `as_str()` method.
/// Only `Tid` (`u64`) lacks `as_str()`, using stack `.to_ascii()` instead.
fn syntax_has_as_str(ty: &str) -> bool {
    ty != "crate::syntax::Tid"
}

/// Strip `r#` prefix from a Rust field name for use as a variable name.
fn clean_field_name(name: &str) -> String {
    name.strip_prefix("r#").unwrap_or(name).to_string()
}

/// Returns true if this field kind should be skipped entirely in CBOR encoding.
fn is_json_only(kind: &FieldKind) -> bool {
    match kind {
        FieldKind::JsonValue => true,
        FieldKind::Array { inner, .. } => is_json_only(inner),
        _ => false,
    }
}

/// Return the check expression for whether an optional field should be emitted.
fn option_check(f: &CborField) -> String {
    let access = format!("self.{}", f.rust_field);
    if f.rust_type.starts_with("Vec<") {
        format!("!{access}.is_empty()")
    } else if f.rust_type.starts_with("Option<") {
        format!("{access}.is_some()")
    } else {
        "true".to_string()
    }
}

/// Compare two string keys by CBOR encoding order (same as crate::cbor::encode::cbor_key_cmp).
fn cbor_key_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    let a_len = cbor_header_len(a.len() as u64) + a.len();
    let b_len = cbor_header_len(b.len() as u64) + b.len();
    a_len
        .cmp(&b_len)
        .then_with(|| a.as_bytes().cmp(b.as_bytes()))
}

fn cbor_header_len(value: u64) -> usize {
    if value < 24 {
        1
    } else if value <= u8::MAX as u64 {
        2
    } else if value <= u16::MAX as u64 {
        3
    } else if value <= u32::MAX as u64 {
        5
    } else {
        9
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::config::{Config, PackageConfig};
    use crate::gen_struct::GenContext;
    use crate::loader;
    use std::collections::HashMap;
    use std::path::Path;

    fn test_ctx() -> Option<(Config, HashMap<String, shrike::lexicon::Schema>)> {
        if !Path::new("../../lexicons").is_dir() {
            return None;
        }
        let cfg = Config::load(Path::new("../../lexgen.json")).unwrap();
        let schemas = loader::load_schemas(Path::new("../../lexicons")).unwrap();
        Some((cfg, schemas))
    }

    #[test]
    fn gen_strong_ref_cbor() {
        let Some((cfg, schemas)) = test_ctx() else {
            return;
        };
        let schema = schemas.get("com.atproto.repo.strongRef").unwrap();
        let ctx = GenContext {
            schema,
            cfg: &cfg,
            schemas: &schemas,
            caller_module: "crate::api::com::atproto",
        };
        if let shrike::lexicon::Def::Object(obj) = &schema.defs["main"] {
            let code = gen_cbor_impl(&ctx, "RepoStrongRef", obj).unwrap();
            assert!(code.contains("pub fn to_cbor(&self)"), "code:\n{code}");
            assert!(code.contains("pub fn encode_cbor(&self"), "code:\n{code}");
            assert!(
                code.contains("pub fn from_cbor(data: &[u8])"),
                "code:\n{code}"
            );
            assert!(
                code.contains("pub fn decode_cbor(decoder:"),
                "code:\n{code}"
            );
            // Fields should be in CBOR key order: "cid" (3 bytes) before "uri" (3 bytes),
            // then sorted lexicographically: "cid" < "uri"
            let cid_pos = code.find("\"cid\"").unwrap();
            let uri_pos = code.find("\"uri\"").unwrap();
            assert!(
                cid_pos < uri_pos,
                "cid should come before uri in CBOR order"
            );
        } else {
            panic!("expected Object def");
        }
    }

    #[test]
    fn gen_feed_post_cbor() {
        let Some((cfg, schemas)) = test_ctx() else {
            return;
        };
        let schema = schemas.get("app.bsky.feed.post").unwrap();
        let ctx = GenContext {
            schema,
            cfg: &cfg,
            schemas: &schemas,
            caller_module: "crate::api::app::bsky",
        };
        if let shrike::lexicon::Def::Record(rec) = &schema.defs["main"] {
            let code = gen_cbor_impl(&ctx, "FeedPost", &rec.record).unwrap();
            assert!(code.contains("pub fn to_cbor(&self)"), "code:\n{code}");
            assert!(
                code.contains("pub fn from_cbor(data: &[u8])"),
                "code:\n{code}"
            );
            // "text" (4 bytes) should come before "embed" (5 bytes) in CBOR order
            // because shorter keys sort first
            let text_pos = code.find("encode_text(\"text\")").unwrap();
            let embed_pos = code.find("\"embed\"").unwrap();
            assert!(
                text_pos < embed_pos,
                "text (4 chars) should come before embed (5 chars) in CBOR key order"
            );
        } else {
            panic!("expected Record def");
        }
    }

    #[test]
    fn cbor_key_order_sorts_by_length_then_lex() {
        use std::cmp::Ordering;
        // Same length, lex order
        assert_eq!(cbor_key_cmp("cid", "uri"), Ordering::Less);
        // Shorter first
        assert_eq!(cbor_key_cmp("text", "embed"), Ordering::Less);
        assert_eq!(cbor_key_cmp("a", "bb"), Ordering::Less);
    }

    #[test]
    fn referenced_array_alias_uses_array_cbor_encoding() {
        let schema: shrike::lexicon::Schema = serde_json::from_str(
            r##"{
                "lexicon": 1,
                "id": "com.example.arrayAlias",
                "defs": {
                    "main": {
                        "type": "object",
                        "required": ["items"],
                        "properties": {
                            "items": {"type": "ref", "ref": "#items"}
                        }
                    },
                    "items": {
                        "type": "array",
                        "items": {"type": "union", "refs": ["#item"]}
                    },
                    "item": {
                        "type": "object",
                        "required": ["value"],
                        "properties": {
                            "value": {"type": "string"}
                        }
                    }
                }
            }"##,
        )
        .unwrap();
        let cfg = Config {
            packages: vec![PackageConfig {
                prefix: "com.example".to_string(),
                module: "com::example".to_string(),
                out_dir: "src/api/com/example".to_string(),
            }],
        };
        let mut schemas = HashMap::new();
        schemas.insert(schema.id.clone(), schema);
        let schema = &schemas["com.example.arrayAlias"];
        let ctx = GenContext {
            schema,
            cfg: &cfg,
            schemas: &schemas,
            caller_module: "crate::api::com::example",
        };
        let shrike::lexicon::Def::Object(object) = &schema.defs["main"] else {
            panic!("expected object definition");
        };

        let code = gen_cbor_impl(&ctx, "ArrayAlias", object).unwrap();

        assert!(
            code.contains("encode_array_header(self.items.len() as u64)"),
            "code:\n{code}"
        );
        assert!(
            code.contains("ArrayAliasItemsItem::decode_cbor(&mut dec)"),
            "code:\n{code}"
        );
        assert!(
            code.contains("field_items = Some(decoded)"),
            "code:\n{code}"
        );
    }

    /// Arrays of `cid-link` and `blob` must encode and decode every element.
    /// No pinned lexicon has a `blob` array, so this is its only coverage.
    #[test]
    fn cid_link_and_blob_arrays_encode_and_decode_elements() {
        let schema: shrike::lexicon::Schema = serde_json::from_str(
            r##"{
                "lexicon": 1,
                "id": "com.example.linkArrays",
                "defs": {
                    "main": {
                        "type": "object",
                        "required": ["links", "blobs"],
                        "properties": {
                            "links": {"type": "array", "items": {"type": "cid-link"}},
                            "blobs": {"type": "array", "items": {"type": "blob"}}
                        }
                    }
                }
            }"##,
        )
        .unwrap();
        let cfg = Config {
            packages: vec![PackageConfig {
                prefix: "com.example".to_string(),
                module: "com::example".to_string(),
                out_dir: "src/api/com/example".to_string(),
            }],
        };
        let mut schemas = HashMap::new();
        schemas.insert(schema.id.clone(), schema);
        let schema = &schemas["com.example.linkArrays"];
        let ctx = GenContext {
            schema,
            cfg: &cfg,
            schemas: &schemas,
            caller_module: "crate::api::com::example",
        };
        let shrike::lexicon::Def::Object(object) = &schema.defs["main"] else {
            panic!("expected object definition");
        };

        let code = gen_cbor_impl(&ctx, "LinkArrays", object).unwrap();

        for expected in [
            // Encode: both the canonical fast path and the extra_cbor slow path.
            "encode_array_header(self.links.len() as u64)",
            "encode_array_header(self.blobs.len() as u64)",
            "encode_cid(&cid)",
            "item.encode_cbor(buf)",
            "item.encode_cbor(&mut vbuf)",
            // Decode: elements are pushed, and the wrong element type is an error.
            "field_links.push(crate::api::CidLink",
            "field_blobs.push(crate::api::Blob::decode_cbor(&mut dec)?)",
            "expected CID in array",
        ] {
            assert!(code.contains(expected), "missing {expected:?} in:\n{code}");
        }
    }
}
