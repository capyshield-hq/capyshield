mod common;

use capyshield_reach::*;
use common::*;

#[test]
fn php_facts() {
    let dir = fixture(
        "php",
        &[
            (
                "composer.json",
                r#"{"require":{"php":">=8.2","ext-json":"*","monolog/monolog":"^3","unused/pkg":"1","laravel/sanctum":"^4","symfony/polyfill-mbstring":"^1"},"require-dev":{"phpunit/phpunit":"^11"}}"#,
            ),
            (
                "composer.lock",
                r#"{"packages":[
                    {"name":"monolog/monolog","autoload":{"psr-4":{"Monolog\\":"src/Monolog"}}},
                    {"name":"unused/pkg","autoload":{"psr-4":{"Unused\\Pkg\\":"src/"}}},
                    {"name":"laravel/sanctum","autoload":{"psr-4":{"Laravel\\Sanctum\\":"src/"}},"extra":{"laravel":{"providers":["Laravel\\Sanctum\\SanctumServiceProvider"]}}},
                    {"name":"symfony/polyfill-mbstring","autoload":{"files":["bootstrap.php"]}}],
                  "packages-dev":[{"name":"phpunit/phpunit","autoload":{"classmap":["src/"]}}]}"#,
            ),
            ("src/App.php", "<?php\nnamespace App;\n\nuse Monolog\\Logger;\n"),
            ("vendor/unused/pkg/src/X.php", "<?php\nuse Unused\\Pkg\\X;\n"),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert_eq!(fact(&repo, Ecosystem::Php, "monolog/monolog"), (Scope::Direct, true, true));
    assert_eq!(fact(&repo, Ecosystem::Php, "unused/pkg"), (Scope::Direct, false, true));
    assert_eq!(
        fact(&repo, Ecosystem::Php, "laravel/sanctum"),
        (Scope::Direct, true, true),
        "Laravel auto-discovery"
    );
    assert_eq!(
        fact(&repo, Ecosystem::Php, "symfony/polyfill-mbstring"),
        (Scope::Direct, true, false),
        "no namespace, but `files` autoload runs on every request"
    );
    assert_eq!(fact(&repo, Ecosystem::Php, "phpunit/phpunit").0, Scope::DevOnly);
}

#[test]
fn php_files_autoload_counts_as_used() {
    let dir = fixture(
        "php-files",
        &[
            ("composer.json", r#"{"require":{"guzzlehttp/promises":"^2"}}"#),
            (
                "composer.lock",
                r#"{"packages":[{"name":"guzzlehttp/promises","autoload":{"psr-4":{"GuzzleHttp\\Promise\\":"src/"},"files":["src/functions_include.php"]}}]}"#,
            ),
            ("src/App.php", "<?php\necho 'no namespace reference';\n"),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert_eq!(fact(&repo, Ecosystem::Php, "guzzlehttp/promises"), (Scope::Direct, true, true));
}
