use super::{MARKERS, render};

const README: &str = include_str!("../../../README.md");
const NEXT: [&str; 5] = [
    "wirezap-v12.34.56",
    "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcd",
    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
];

#[test]
fn updates_the_real_readme_and_is_idempotent() -> Result<(), &'static str> {
    let [tag, source, msi, deb, archive] = NEXT;
    let rendered = render(README, NEXT)?;
    let base = "https://github.com/YurilLAB/WireZap/releases";
    let url = format!("{base}/download/{tag}");
    assert!(rendered.contains(&format!("Latest release · 12.34.56]({base}/latest)")));
    assert!(rendered.contains(&format!("[SHA256SUMS]({url}/SHA256SUMS)")));
    assert!(rendered.contains(&format!("[Release notes]({base}/tag/{tag})")));
    for (suffix, hash) in [
        ("Windows_x64.msi", msi),
        ("Linux_amd64.deb", deb),
        ("Linux_x86_64.tar.gz", archive),
    ] {
        let file = format!("WireZap_12.34.56_{suffix}");
        // The download row, verification command and installation instructions.
        assert_eq!(rendered.matches(&file).count(), 3);
        assert!(rendered.contains(&format!("{url}/{file}) | `{hash}` |")));
        assert_eq!(rendered.matches(hash).count(), 2);
        if suffix.ends_with(".msi") {
            assert!(rendered.contains(&format!("$file = '{file}'\n    $expected = '{hash}'")));
        } else {
            assert!(rendered.contains(&format!("'{hash}  {file}' | sha256sum --check --strict -")));
        }
    }
    assert!(rendered.contains("sudo apt install ./WireZap_12.34.56_Linux_amd64.deb"));
    assert!(rendered.contains(&format!("--source-digest {source} ")));
    assert_eq!(render(&rendered, NEXT)?, rendered);
    Ok(())
}

#[test]
fn preserves_prose_and_removes_only_the_previous_release_blocks() -> Result<(), &'static str> {
    let [(a, b), (c, d)] = MARKERS;
    let input = format!("Before\n{a}\nold links\n{b}\nKeep 1.0.0\n{c}\nold hashes\n{d}\nAfter");
    let output = render(&input, NEXT)?;
    assert!(output.starts_with(&format!("Before\n{a}")));
    assert!(output.contains(&format!("{b}\nKeep 1.0.0\n{c}")));
    assert!(output.ends_with(&format!("{d}\nAfter")));
    assert!(!output.contains("old links") && !output.contains("old hashes"));
    Ok(())
}

#[test]
fn refuses_missing_duplicate_or_interleaved_boundaries() {
    for (start, end) in MARKERS {
        for marker in [start, end] {
            assert!(render(&README.replace(marker, ""), NEXT).is_err());
            assert!(render(&format!("{README}{marker}"), NEXT).is_err());
        }
    }
    let [(a, b), (c, d)] = MARKERS;
    assert!(render(&format!("{a}{c}{b}{d}"), NEXT).is_err());
}

#[test]
fn rejects_untrusted_substitutions() {
    for (index, value) in [
        (0, "v1.0.0"),
        (0, "wirezap-v1..0"),
        (0, "wirezap-v1.2.3-rc.1"),
        (0, "wirezap-v1.2.3\n"),
        (0, "wirezap-v1.2.3/other"),
        (1, "main"),
        (1, NEXT[2]),
        (2, "missing"),
        (3, NEXT[1]),
        (
            4,
            "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
        ),
    ] {
        let mut args = NEXT;
        args[index] = value;
        assert!(render(README, args).is_err(), "accepted {value:?}");
    }
}
