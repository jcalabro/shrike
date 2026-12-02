#![no_main]
use libfuzzer_sys::fuzz_target;
use shrike::oauth::scopes::{AtprotoScope, ScopePermissions, SpacePermission};

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(perm) = s.parse::<SpacePermission>() {
            let rendered = perm.to_string();
            let reparsed: SpacePermission = rendered
                .parse()
                .expect("rendered SpacePermission must reparse");
            assert_eq!(perm, reparsed);
            assert_eq!(rendered, reparsed.to_string());
        }
        let _ = s.parse::<AtprotoScope>();
        let perms = ScopePermissions::with_transition_scopes(s);
        let _ = perms.allows_space_read("did:plc:abc", "com.example.space", "self");
    }
});
