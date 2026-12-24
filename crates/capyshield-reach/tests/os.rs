mod common;

use capyshield_reach::*;
use common::*;

#[test]
fn os_facts_from_dockerfile() {
    let dir = fixture(
        "os",
        &[
            (
                "Dockerfile",
                "FROM golang:1.23 AS build\nRUN go build -o /app .\n\nFROM --platform=linux/amd64 docker.io/library/nginx:1.27-alpine\n# comment\nRUN apk add --no-cache curl \\\n    openssl=3.3.2-r0 \\\n && rm -rf /var/cache/apk/*\nCOPY --from=build /app /app\nCMD [\"/usr/sbin/nginx\", \"-g\", \"daemon off;\"]\n",
            ),
            ("worker/Dockerfile", "FROM redis:7\n"),
            ("docker-compose.yml", "services:\n  db:\n    image: \"postgres:16\"\n"),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert_eq!(
        fact(&repo, Ecosystem::Os, "nginx"),
        (Scope::Direct, true, false),
        "base image, run by CMD"
    );
    assert!(fact(&repo, Ecosystem::Os, "nginx-mod-http-geoip").1, "nginx's own packages");
    assert_eq!(
        fact(&repo, Ecosystem::Os, "curl"),
        (Scope::Direct, false, false),
        "installed, not run"
    );
    assert_eq!(fact(&repo, Ecosystem::Os, "openssl").0, Scope::Direct, "version pin stripped");
    assert_eq!(
        fact(&repo, Ecosystem::Os, "libssl3"),
        (Scope::Transitive, false, false),
        "from the base image"
    );
    assert!(!fact(&repo, Ecosystem::Os, "golang").1, "build stage doesn't run");
    assert_eq!(
        fact(&repo, Ecosystem::Os, "redis"),
        (Scope::Direct, true, false),
        "no CMD: the image's program"
    );
    assert_eq!(
        fact(&repo, Ecosystem::Os, "postgres"),
        (Scope::Direct, true, false),
        "Compose image"
    );
}
