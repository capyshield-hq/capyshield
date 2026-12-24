mod common;

use capyshield_reach::*;
use common::*;

#[test]
fn dart_facts() {
    let dir = fixture(
        "dart",
        &[
            (
                "pubspec.yaml",
                "name: app\ndependencies:\n  flutter:\n    sdk: flutter\n  http: ^1.2.0\n  unused_pkg: ^1.0.0\ndev_dependencies:\n  flutter_test:\n    sdk: flutter\n",
            ),
            (
                "pubspec.lock",
                "packages:\n  http:\n    dependency: \"direct main\"\n  meta:\n    dependency: transitive\n  flutter_lints:\n    dependency: \"direct dev\"\n",
            ),
            (
                "lib/main.dart",
                "import 'package:http/http.dart' as http;\nimport 'src/local.dart';\n",
            ),
            ("test/widget_test.dart", "import 'package:unused_pkg/x.dart';\n"),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert_eq!(fact(&repo, Ecosystem::Dart, "http"), (Scope::Direct, true, true));
    assert_eq!(
        fact(&repo, Ecosystem::Dart, "unused_pkg"),
        (Scope::Direct, false, true),
        "test/ skipped"
    );
    assert_eq!(fact(&repo, Ecosystem::Dart, "flutter_test").0, Scope::DevOnly);
    assert_eq!(fact(&repo, Ecosystem::Dart, "flutter_lints").0, Scope::DevOnly);
    assert_eq!(fact(&repo, Ecosystem::Dart, "meta").0, Scope::Transitive);
}
