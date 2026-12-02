use std::fmt;
use std::str::FromStr;

use super::syntax::{self, Field, Syntax};
use super::{InvalidScope, define_str_enum};

define_str_enum! {
    /// A data access action controlled by a [`SpacePermission`].
    SpaceAction {
        ReadSelf => "read_self",
        Read => "read",
        Create => "create",
        Update => "update",
        Delete => "delete",
    }
}

impl SpaceAction {
    /// Default actions when `action` is omitted (`read_self` is omitted
    /// because `read` already implies it).
    pub const DEFAULT: [SpaceAction; 4] = [
        SpaceAction::Read,
        SpaceAction::Create,
        SpaceAction::Update,
        SpaceAction::Delete,
    ];
}

define_str_enum! {
    /// A space-management operation controlled by a [`SpacePermission`].
    SpaceManage {
        Create => "create",
        Update => "update",
        Delete => "delete",
    }
}

/// The `authority` parameter of a [`SpacePermission`]: `"self"` (the granting
/// user, unresolved), `"*"` (any authority), or a concrete DID.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SpaceAuthority {
    /// `"self"` — unresolved; matches nothing until resolved with
    /// [`SpacePermission::with_resolved_authority`].
    Self_,
    /// `"*"` — matches any authority DID.
    Any,
    /// A specific authority DID.
    Did(String),
}

impl SpaceAuthority {
    /// The string representation in a scope string.
    pub fn as_str(&self) -> &str {
        match self {
            SpaceAuthority::Self_ => "self",
            SpaceAuthority::Any => "*",
            SpaceAuthority::Did(did) => did,
        }
    }

    pub(crate) fn from_str_param(value: &str) -> Option<Self> {
        match value {
            "self" => Some(SpaceAuthority::Self_),
            "*" => Some(SpaceAuthority::Any),
            did if crate::syntax::Did::validate(did).is_ok() => {
                Some(SpaceAuthority::Did(did.to_string()))
            }
            _ => None,
        }
    }
}

impl fmt::Display for SpaceAuthority {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SpaceAuthority {
    type Err = InvalidScope;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_str_param(s).ok_or_else(|| InvalidScope::new(s))
    }
}

/// A `space:` permission: reading, writing, or managing records inside AT
/// Protocol Spaces.
///
/// Follows `@atproto/oauth-scopes` `SpacePermission`:
/// - `spaceType` (positional or `?spaceType=...`): NSID or `*` (required)
/// - `authority`: `"self"` (default), `"*"`, or a DID
/// - `skey`: `"*"` (default) or a valid record key
/// - `collection`: omitted (default, no write targets) or one or more NSIDs / `*`
/// - `action`: `[read, create, update, delete]` (default, preserved even when `manage` is set)
/// - `manage`: omitted (default) or one or more of `create`, `update`, `delete`
///
/// ```
/// use shrike::oauth::scopes::{SpaceAction, SpacePermission};
///
/// let perm: SpacePermission =
///     "space:com.atmoboards.forum?authority=*&collection=com.atmoboards.thread"
///         .parse()
///         .unwrap();
/// assert!(perm.matches_read("did:plc:abc", "com.atmoboards.forum", "default"));
/// assert!(perm.matches_write(
///     "did:plc:abc",
///     "com.atmoboards.forum",
///     "default",
///     "com.atmoboards.thread",
///     SpaceAction::Create,
/// ));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SpacePermission {
    space_type: String,
    authority: SpaceAuthority,
    skey: String,
    collection: Option<Vec<String>>,
    action: Vec<SpaceAction>,
    manage: Option<Vec<SpaceManage>>,
}

fn is_authority_param(value: &str) -> bool {
    SpaceAuthority::from_str_param(value).is_some()
}

fn is_skey_param(value: &str) -> bool {
    value == "*" || crate::syntax::RecordKey::validate(value).is_ok()
}

const FIELDS: &[Field] = &[
    Field {
        name: "spaceType",
        multiple: false,
        required: true,
        validate: syntax::is_nsid_or_wildcard,
    },
    Field {
        name: "authority",
        multiple: false,
        required: false,
        validate: is_authority_param,
    },
    Field {
        name: "skey",
        multiple: false,
        required: false,
        validate: is_skey_param,
    },
    Field {
        name: "collection",
        multiple: true,
        required: false,
        validate: syntax::is_nsid_or_wildcard,
    },
    Field {
        name: "action",
        multiple: true,
        required: false,
        validate: |v| SpaceAction::from_name(v).is_some(),
    },
    Field {
        name: "manage",
        multiple: true,
        required: false,
        validate: |v| SpaceManage::from_name(v).is_some(),
    },
];

fn normalize_collections(values: Vec<String>) -> Vec<String> {
    if values.len() > 1 {
        if values.iter().any(|c| c == "*") {
            return vec!["*".to_string()];
        }
        return syntax::sorted_unique(&values);
    }
    values
}

fn normalize_actions(values: &[SpaceAction]) -> Vec<SpaceAction> {
    SpaceAction::ALL
        .into_iter()
        .filter(|a| values.contains(a))
        .collect()
}

fn normalize_manage(values: &[SpaceManage]) -> Vec<SpaceManage> {
    SpaceManage::ALL
        .into_iter()
        .filter(|m| values.contains(m))
        .collect()
}

impl SpacePermission {
    /// The space type NSID, or `"*"` for any space type.
    pub fn space_type(&self) -> &str {
        &self.space_type
    }

    /// The authority constraint (`self`, `*`, or a concrete DID).
    pub fn authority(&self) -> &SpaceAuthority {
        &self.authority
    }

    /// The space key constraint (`"*"` or a record key).
    pub fn skey(&self) -> &str {
        &self.skey
    }

    /// The permitted write collections, or `None` when none are named.
    pub fn collection(&self) -> Option<&[String]> {
        self.collection.as_deref()
    }

    /// The permitted data actions (defaults to `[read, create, update, delete]`).
    pub fn action(&self) -> &[SpaceAction] {
        &self.action
    }

    /// The permitted management operations, or `None` when none are granted.
    pub fn manage(&self) -> Option<&[SpaceManage]> {
        self.manage.as_deref()
    }

    /// Whether this permission explicitly names write collections.
    pub fn has_collections(&self) -> bool {
        self.collection.is_some()
    }

    /// Whether `authority` is the unresolved `"self"` placeholder.
    pub fn is_self_authority(&self) -> bool {
        self.authority == SpaceAuthority::Self_
    }

    /// Materializes a space type's declared collections into a bare
    /// `space:<type>` grant. Returns `None` if any collection is neither an
    /// NSID nor `*`. If collections are already set or `collections` is empty,
    /// returns `Some(self.clone())`.
    pub fn with_default_collections<S: Into<String>>(
        &self,
        collections: impl IntoIterator<Item = S>,
    ) -> Option<Self> {
        if self.has_collections() {
            return Some(self.clone());
        }
        let cols: Vec<String> = collections.into_iter().map(Into::into).collect();
        if cols.is_empty() {
            return Some(self.clone());
        }
        if !cols.iter().all(|c| syntax::is_nsid_or_wildcard(c)) {
            return None;
        }
        let mut next = self.clone();
        next.collection = Some(normalize_collections(cols));
        Some(next)
    }

    /// Resolves an `authority` of `"self"` to the granting user's DID.
    /// If `authority` is not `"self"`, returns a clone unchanged.
    pub fn with_resolved_authority(&self, user_did: &crate::syntax::Did) -> Self {
        if self.authority != SpaceAuthority::Self_ {
            return self.clone();
        }
        let mut next = self.clone();
        next.authority = SpaceAuthority::Did(user_did.as_str().to_string());
        next
    }

    fn matches_reference(&self, authority: &str, space_type: &str, skey: &str) -> bool {
        if self.space_type != "*" && self.space_type != space_type {
            return false;
        }
        match &self.authority {
            SpaceAuthority::Any => {}
            // An unresolved `self` authority never matches a concrete DID target.
            SpaceAuthority::Self_ => {
                if authority != "self" {
                    return false;
                }
            }
            SpaceAuthority::Did(d) => {
                if d != authority {
                    return false;
                }
            }
        }
        if self.skey != "*" && self.skey != skey {
            return false;
        }
        true
    }

    /// Whether this permission allows reading records from all writers in the space.
    pub fn matches_read(&self, authority: &str, space_type: &str, skey: &str) -> bool {
        self.matches_reference(authority, space_type, skey)
            && self.action.contains(&SpaceAction::Read)
    }

    /// Whether this permission allows reading the user's own records in the space
    /// (`read` implies `read_self`).
    pub fn matches_read_self(&self, authority: &str, space_type: &str, skey: &str) -> bool {
        self.matches_reference(authority, space_type, skey)
            && (self.action.contains(&SpaceAction::Read)
                || self.action.contains(&SpaceAction::ReadSelf))
    }

    /// Whether this permission allows writing (`create`, `update`, or `delete`)
    /// records of `collection` in the space.
    ///
    /// Returns `false` if `action` is `Read` or `ReadSelf`, or if no
    /// collections are granted.
    pub fn matches_write(
        &self,
        authority: &str,
        space_type: &str,
        skey: &str,
        collection: &str,
        action: SpaceAction,
    ) -> bool {
        if matches!(action, SpaceAction::Read | SpaceAction::ReadSelf) {
            return false;
        }
        if !self.matches_reference(authority, space_type, skey) {
            return false;
        }
        if !self.action.contains(&action) {
            return false;
        }
        self.collection
            .as_ref()
            .is_some_and(|cols| cols.iter().any(|c| c == "*" || c == collection))
    }

    /// Whether this permission allows a space management operation (`create`,
    /// `update`, or `delete`).
    pub fn matches_manage(
        &self,
        authority: &str,
        space_type: &str,
        skey: &str,
        op: SpaceManage,
    ) -> bool {
        self.matches_reference(authority, space_type, skey)
            && self.manage.as_ref().is_some_and(|m| m.contains(&op))
    }

    /// The scope that would allow reading all writers in the target space.
    pub fn scope_needed_for_read(authority: &str, space_type: &str, skey: &str) -> String {
        Self::format_needed(authority, space_type, skey, None, SpaceAction::Read, None)
    }

    /// The scope that would allow reading the user's own repo in the target space.
    pub fn scope_needed_for_read_self(authority: &str, space_type: &str, skey: &str) -> String {
        Self::format_needed(
            authority,
            space_type,
            skey,
            None,
            SpaceAction::ReadSelf,
            None,
        )
    }

    /// The scope that would allow writing (`create`/`update`/`delete`) `collection`
    /// in the target space.
    pub fn scope_needed_for_write(
        authority: &str,
        space_type: &str,
        skey: &str,
        collection: &str,
        action: SpaceAction,
    ) -> String {
        let col = match action {
            SpaceAction::Read | SpaceAction::ReadSelf => None,
            SpaceAction::Create | SpaceAction::Update | SpaceAction::Delete => Some(collection),
        };
        Self::format_needed(authority, space_type, skey, col, action, None)
    }

    /// The scope that would allow management operation `op` on the target space.
    /// Uses `action=read_self` (the narrowest action) to avoid suggesting broader
    /// permissions, matching `@atproto/oauth-scopes`.
    pub fn scope_needed_for_manage(
        authority: &str,
        space_type: &str,
        skey: &str,
        op: SpaceManage,
    ) -> String {
        Self::format_needed(
            authority,
            space_type,
            skey,
            None,
            SpaceAction::ReadSelf,
            Some(op),
        )
    }

    fn format_needed(
        authority: &str,
        space_type: &str,
        skey: &str,
        collection: Option<&str>,
        action: SpaceAction,
        manage: Option<SpaceManage>,
    ) -> String {
        let mut params: Vec<(&str, &str)> = Vec::new();
        if authority != "self" {
            params.push(("authority", authority));
        }
        if skey != "*" {
            params.push(("skey", skey));
        }
        if let Some(c) = collection {
            params.push(("collection", c));
        }
        params.push(("action", action.as_str()));
        if let Some(m) = manage {
            params.push(("manage", m.as_str()));
        }
        syntax::format("space", Some(space_type), &params)
    }

    pub(crate) fn from_syntax(syntax: &Syntax) -> Option<Self> {
        let mut values = syntax::parse(syntax, FIELDS, "spaceType")?.into_iter();
        let space_type = values.next()?.one()?;
        let authority = match values.next()? {
            syntax::Parsed::Absent => SpaceAuthority::Self_,
            parsed => SpaceAuthority::from_str_param(&parsed.one()?)?,
        };
        let skey = match values.next()? {
            syntax::Parsed::Absent => "*".to_string(),
            parsed => parsed.one()?,
        };
        let collection = match values.next()? {
            syntax::Parsed::Absent => None,
            parsed => Some(normalize_collections(parsed.many()?)),
        };
        let action = match values.next()? {
            syntax::Parsed::Absent => SpaceAction::DEFAULT.to_vec(),
            parsed => {
                let raw: Vec<SpaceAction> = parsed
                    .many()?
                    .iter()
                    .map(|v| SpaceAction::from_name(v))
                    .collect::<Option<_>>()?;
                normalize_actions(&raw)
            }
        };
        let manage = match values.next()? {
            syntax::Parsed::Absent => None,
            parsed => {
                let raw: Vec<SpaceManage> = parsed
                    .many()?
                    .iter()
                    .map(|v| SpaceManage::from_name(v))
                    .collect::<Option<_>>()?;
                Some(normalize_manage(&raw))
            }
        };
        Some(SpacePermission {
            space_type,
            authority,
            skey,
            collection,
            action,
            manage,
        })
    }
}

impl FromStr for SpacePermission {
    type Err = InvalidScope;

    fn from_str(scope: &str) -> Result<Self, Self::Err> {
        Syntax::from_scope(scope, "space")
            .and_then(|s| Self::from_syntax(&s))
            .ok_or_else(|| InvalidScope::new(scope))
    }
}

impl fmt::Display for SpacePermission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let collection = self
            .collection
            .as_ref()
            .map(|cols| normalize_collections(cols.clone()));
        let action = normalize_actions(&self.action);
        let manage = self.manage.as_ref().map(|m| normalize_manage(m));

        let mut params: Vec<(&str, &str)> = Vec::new();
        if self.authority != SpaceAuthority::Self_ {
            params.push(("authority", self.authority.as_str()));
        }
        if self.skey != "*" {
            params.push(("skey", &self.skey));
        }
        if let Some(cols) = &collection {
            params.extend(cols.iter().map(|c| ("collection", c.as_str())));
        }
        if action.as_slice() != SpaceAction::DEFAULT {
            params.extend(action.iter().map(|a| ("action", a.as_str())));
        }
        if let Some(ms) = &manage {
            params.extend(ms.iter().map(|m| ("manage", m.as_str())));
        }
        f.write_str(&syntax::format("space", Some(&self.space_type), &params))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::SpaceAction::*;
    use super::*;

    const FORUM_TYPE: &str = "com.atmoboards.forum";
    const FORUM_AUTH: &str = "did:plc:abc";
    const FORUM_SKEY: &str = "default";
    const THREAD: &str = "com.atmoboards.thread";

    fn parse(s: &str) -> Option<SpacePermission> {
        s.parse().ok()
    }

    fn grant(params: &str) -> SpacePermission {
        format!("space:{FORUM_TYPE}?authority=*{params}")
            .parse()
            .unwrap()
    }

    #[test]
    fn parses_defaults_and_full_scopes() {
        let p = parse("space:com.atmoboards.forum").unwrap();
        assert_eq!(p.space_type(), FORUM_TYPE);
        assert_eq!(p.authority(), &SpaceAuthority::Self_);
        assert_eq!(p.skey(), "*");
        assert_eq!(p.collection(), None);
        assert_eq!(p.action(), SpaceAction::DEFAULT);
        assert_eq!(p.manage(), None);
        assert!(p.is_self_authority());
        assert!(!p.has_collections());

        // Query-only form
        let q = parse("space?spaceType=com.atmoboards.forum&authority=*").unwrap();
        assert_eq!(q.to_string(), "space:com.atmoboards.forum?authority=*");

        // Fully specified
        let full = parse(
            "space:com.atmoboards.forum?authority=did:plc:abc&skey=default&collection=com.atmoboards.thread&action=create&action=update&manage=update&manage=delete",
        )
        .unwrap();
        assert_eq!(full.authority(), &SpaceAuthority::Did(FORUM_AUTH.into()));
        assert_eq!(full.skey(), FORUM_SKEY);
        assert_eq!(full.collection(), Some(&[THREAD.to_string()][..]));
        assert_eq!(full.action(), &[Create, Update]);
        assert_eq!(
            full.manage(),
            Some(&[SpaceManage::Update, SpaceManage::Delete][..])
        );

        // Default action is preserved even when manage is set
        let with_manage = parse("space:com.atmoboards.forum?manage=create").unwrap();
        assert_eq!(with_manage.action(), SpaceAction::DEFAULT);
        assert_eq!(with_manage.manage(), Some(&[SpaceManage::Create][..]));
        assert_eq!(
            with_manage.to_string(),
            "space:com.atmoboards.forum?manage=create"
        );

        for invalid in [
            "repo:com.atmoboards.forum",
            "space",
            "space:",
            "space:invalid",
            "space?type=com.atmoboards.forum",
            "space:*?authority=not-a-did",
            "space:*?authority=did:web3:example",
            "space:com.atmoboards.forum?action=bogus",
            "space:com.atmoboards.forum?manage=bogus",
            "space:com.atmoboards.forum?collection=not_an_nsid",
            "space:com.atmoboards.forum?skey=",
            "space:com.atmoboards.forum?skey=..",
            "space:com.atmoboards.forum?skey=a%2Fb",
            "space:com.atmoboards.forum?spaceType=com.atmoboards.forum",
        ] {
            assert!(parse(invalid).is_none(), "should reject: {invalid}");
        }
    }

    #[test]
    fn scope_needed_for_matches_reference() {
        assert_eq!(
            SpacePermission::scope_needed_for_read(FORUM_AUTH, FORUM_TYPE, FORUM_SKEY),
            "space:com.atmoboards.forum?authority=did:plc:abc&skey=default&action=read"
        );
        assert_eq!(
            SpacePermission::scope_needed_for_write(
                FORUM_AUTH, FORUM_TYPE, FORUM_SKEY, THREAD, Create,
            ),
            "space:com.atmoboards.forum?authority=did:plc:abc&skey=default&collection=com.atmoboards.thread&action=create"
        );
        assert_eq!(
            SpacePermission::scope_needed_for_manage(
                FORUM_AUTH,
                FORUM_TYPE,
                FORUM_SKEY,
                SpaceManage::Update,
            ),
            "space:com.atmoboards.forum?authority=did:plc:abc&skey=default&action=read_self&manage=update"
        );
        assert_eq!(
            SpacePermission::scope_needed_for_read_self("*", "*", "*"),
            "space:*?authority=*&action=read_self"
        );
    }

    #[test]
    fn matching_rules_and_transformations() {
        // read / read_self
        assert!(grant("").matches_read(FORUM_AUTH, FORUM_TYPE, FORUM_SKEY));
        assert!(grant("").matches_read_self(FORUM_AUTH, FORUM_TYPE, FORUM_SKEY));
        assert!(!grant("&action=read_self").matches_read(FORUM_AUTH, FORUM_TYPE, FORUM_SKEY));
        assert!(grant("&action=read_self").matches_read_self(FORUM_AUTH, FORUM_TYPE, FORUM_SKEY));
        assert!(!grant("&action=create").matches_read(FORUM_AUTH, FORUM_TYPE, FORUM_SKEY));

        // writes require collection
        assert!(!grant("").matches_write(FORUM_AUTH, FORUM_TYPE, FORUM_SKEY, THREAD, Create));
        assert!(
            grant("&collection=*")
                .matches_write(FORUM_AUTH, FORUM_TYPE, FORUM_SKEY, THREAD, Create)
        );
        assert!(
            grant("&collection=*").matches_write(FORUM_AUTH, FORUM_TYPE, FORUM_SKEY, "*", Delete)
        );
        assert!(
            !grant(&format!("&collection={THREAD}"))
                .matches_write(FORUM_AUTH, FORUM_TYPE, FORUM_SKEY, "*", Delete)
        );
        assert!(
            !grant("&action=read&collection=*")
                .matches_write(FORUM_AUTH, FORUM_TYPE, FORUM_SKEY, THREAD, Create)
        );

        // unresolved self authority matches nothing
        let self_grant = parse("space:com.atmoboards.forum").unwrap();
        assert!(!self_grant.matches_read(FORUM_AUTH, FORUM_TYPE, FORUM_SKEY));
        let forum_did: crate::syntax::Did = FORUM_AUTH.parse().unwrap();
        let resolved = self_grant.with_resolved_authority(&forum_did);
        assert!(resolved.matches_read(FORUM_AUTH, FORUM_TYPE, FORUM_SKEY));
        assert!(!resolved.matches_read("did:plc:other", FORUM_TYPE, FORUM_SKEY));

        // with_default_collections
        let materialized = resolved.with_default_collections([THREAD]).unwrap();
        assert!(materialized.matches_write(FORUM_AUTH, FORUM_TYPE, FORUM_SKEY, THREAD, Create));
        // Rejects invalid collection names
        assert!(resolved.with_default_collections(["not_an_nsid"]).is_none());
        // Does not overwrite existing collections
        let unchanged = materialized
            .with_default_collections(["com.atmoboards.reply"])
            .unwrap();
        assert_eq!(unchanged.collection(), Some(&[THREAD.to_string()][..]));

        // manage
        assert!(!grant("").matches_manage(FORUM_AUTH, FORUM_TYPE, FORUM_SKEY, SpaceManage::Update));
        assert!(grant("&manage=update").matches_manage(
            FORUM_AUTH,
            FORUM_TYPE,
            FORUM_SKEY,
            SpaceManage::Update
        ));
        assert!(!grant("&manage=update").matches_manage(
            FORUM_AUTH,
            FORUM_TYPE,
            FORUM_SKEY,
            SpaceManage::Delete
        ));

        // canonical collection dedup / wildcard collapse
        let multi = parse(
            "space:com.atmoboards.forum?collection=com.b.z&collection=com.a.y&collection=com.b.z",
        )
        .unwrap();
        assert_eq!(
            multi.to_string(),
            "space:com.atmoboards.forum?collection=com.a.y&collection=com.b.z"
        );
        let star_col = parse("space:com.atmoboards.forum?collection=com.a.y&collection=*").unwrap();
        assert_eq!(
            star_col.to_string(),
            "space:com.atmoboards.forum?collection=*"
        );
    }
}
