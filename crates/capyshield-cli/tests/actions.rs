use capyshield::actions::{audit, violations};

fn rules(text: &str) -> Vec<(&'static str, usize)> {
    audit("wf.yml", text).unwrap().into_iter().map(|f| (f.rule, f.line)).collect()
}

#[test]
fn hardened_workflow_is_clean() {
    let wf = r#"
on: [push, pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7
        with:
          persist-credentials: "false"
      - uses: ./.github/actions/local
      - uses: docker://alpine:3
      - run: echo "$TITLE"
        env:
          TITLE: ${{ github.event.pull_request.title }}
"#;
    assert_eq!(rules(wf), vec![]);
}

#[test]
fn flags_each_rule_on_its_line() {
    let wf = r#"on:
  pull_request_target:
jobs:
  build:
    permissions: write-all
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: |
          echo "${{ github.event.issue.title }}"
      - uses: actions/github-script@v8
        with:
          script: console.log("${{ github.event.comment.body }}")
  call:
    uses: org/repo/.github/workflows/x.yml@main
"#;
    assert_eq!(
        rules(wf),
        vec![
            ("missing-permissions", 3),
            ("write-all-permissions", 5),
            ("unpinned-uses", 8),
            ("persist-credentials", 8),
            ("untrusted-checkout", 10),
            ("template-injection", 12),
            ("unpinned-uses", 13),
            ("template-injection", 15),
            ("unpinned-uses", 17),
        ]
    );
}

#[test]
fn repeated_uses_get_their_own_lines() {
    let wf = "permissions: {}\njobs:\n  a:\n    steps:\n      - uses: x/y@v1\n  b:\n    steps:\n      - uses: x/y@v1\n";
    assert_eq!(rules(wf), vec![("unpinned-uses", 5), ("unpinned-uses", 8)]);
}

#[test]
fn fail_on_is_a_threshold() {
    let f = audit("wf.yml", "jobs:\n  a:\n    steps:\n      - uses: x/y@v1\n").unwrap();
    // unpinned-uses (high) + missing-permissions (medium)
    assert_eq!(violations(&f, &["critical".into()]), 0);
    assert_eq!(violations(&f, &["high".into()]), 1);
    assert_eq!(violations(&f, &["medium".into()]), 2);
    assert_eq!(violations(&f, &[]), 0);
}
