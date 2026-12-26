//! The cleanup that `tailnetd` runs at each start (`reap_stale_host_state`) works as root, and only the
//! engine can tell whose a file in `/etc/resolver` is. So the cleanup must not open or delete files
//! itself. A test cannot run it, because it would change the host, so this one reads the code.
//!
//! It starts at that function and follows every function it names, in any file of the library. It does
//! not follow methods, and not the engine.

#[path = "support/source.rs"]
mod source;

#[test]
fn the_startup_cleanup_touches_no_files() {
    let sources = source::sources();
    let mut functions = source::functions();
    // The library cannot call what is in a binary.
    functions.retain(|_, found| {
        found.retain(|(path, _)| !path.starts_with("src/bin/"));
        !found.is_empty()
    });
    let start = "reap_stale_host_state";
    let mut pass: Vec<(String, String)> = functions
        .get(start)
        .unwrap_or_else(|| panic!("src/ has no function `{start}` any more"))
        .iter()
        .map(|(path, _)| (path.clone(), start.to_owned()))
        .collect();
    let mut next = 0;
    while let Some((path, name)) = pass.get(next).cloned() {
        next += 1;
        for (_, body) in functions[&name].iter().filter(|(p, _)| *p == path) {
            let code = source::masked(body);
            for file_call in [
                "fs::",
                "File::",
                "OpenOptions",
                "remove_file",
                "remove_dir",
                "remove_dir_all",
                "read_dir",
                "unlink",
                "unlinkat",
            ] {
                assert!(
                    !source::has_word(&code, file_call),
                    "`{name}` in {path} uses `{file_call}`, and the startup cleanup calls it"
                );
            }
            for name_in_use in source::imported_from_fs(&sources, &path) {
                assert!(
                    name_in_use != "*" && !source::has_word(&code, &name_in_use),
                    "{path} imports `{name_in_use}` with something of `fs`, and `{name}` can use it. \
                     The startup cleanup calls `{name}`"
                );
            }
            for called in source::called_in(&sources, &functions, &path, body) {
                if !pass.contains(&called) {
                    pass.push(called);
                }
            }
        }
    }
    // The parts that change the host. If one has a new name, look at whether the search still finds it.
    for part in ["reap_routes", "delete_route", "run_route", "clean_up_dns"] {
        assert!(
            pass.iter().any(|(_, name)| name == part),
            "the search did not reach `{part}`, only {pass:?}"
        );
    }
}
