mod common;

use capyshield_reach::*;
use common::*;

#[test]
fn java_facts() {
    let dir = fixture(
        "java",
        &[
            (
                "pom.xml",
                "<project>\n<dependencyManagement><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-api</artifactId><scope>test</scope></dependency></dependencies></dependencyManagement>\n<dependencies>\n<dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.1</version></dependency>\n<dependency><groupId>junit</groupId><artifactId>junit</artifactId><scope>test</scope></dependency>\n<dependency><groupId>javax.servlet</groupId><artifactId>servlet-api</artifactId><scope>provided</scope></dependency>\n</dependencies>\n<build><plugins><plugin><dependencies><dependency><groupId>x</groupId><artifactId>plugin-dep</artifactId></dependency></dependencies></plugin></plugins></build>\n</project>\n",
            ),
            (
                "app/build.gradle.kts",
                "dependencies {\n    implementation(\"com.squareup.okhttp3:okhttp:4.12.0\")\n    testImplementation(\"io.mockk:mockk:1.13.0\")\n    implementation(libs.retrofit)\n}\n",
            ),
            (
                "gradle.lockfile",
                "com.google.guava:guava:33.0=compileClasspath,runtimeClasspath\norg.hamcrest:hamcrest:2.2=testCompileClasspath\nempty=\n",
            ),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert_eq!(
        fact(&repo, Ecosystem::Java, "org.apache.logging.log4j:log4j-core"),
        (Scope::Direct, false, false)
    );
    assert_eq!(
        fact(&repo, Ecosystem::Java, "org.apache.logging.log4j:log4j-api").0,
        Scope::NotFound,
        "managed only"
    );
    assert_eq!(fact(&repo, Ecosystem::Java, "x:plugin-dep").0, Scope::NotFound, "build plugin");
    assert_eq!(fact(&repo, Ecosystem::Java, "junit:junit").0, Scope::DevOnly);
    assert_eq!(
        fact(&repo, Ecosystem::Java, "javax.servlet:servlet-api").0,
        Scope::Direct,
        "provided still runs"
    );
    assert_eq!(fact(&repo, Ecosystem::Java, "com.squareup.okhttp3:okhttp").0, Scope::Direct);
    assert_eq!(fact(&repo, Ecosystem::Java, "io.mockk:mockk").0, Scope::DevOnly);
    assert_eq!(fact(&repo, Ecosystem::Java, "com.google.guava:guava").0, Scope::Transitive);
    assert_eq!(fact(&repo, Ecosystem::Java, "org.hamcrest:hamcrest").0, Scope::DevOnly);
}

#[test]
fn java_exclusions_and_test_detection() {
    let dir = fixture(
        "java-edge",
        &[
            (
                "pom.xml",
                "<project><dependencies>\n<dependency><groupId>org.example</groupId><artifactId>legacy-test-kit</artifactId><scope>test</scope>\n<exclusions><exclusion><groupId>log4j</groupId><artifactId>log4j</artifactId></exclusion></exclusions></dependency>\n<dependency><groupId>log4j</groupId><artifactId>log4j</artifactId><version>1.2.17</version></dependency>\n</dependencies></project>\n",
            ),
            (
                "build.gradle.kts",
                "val useLatest = true\ndependencies {\n    if (useLatest) {\n        implementation(\"com.squareup.okhttp3:okhttp:4.12.0\")\n    }\n}\n",
            ),
            (
                "build.sbt",
                "libraryDependencies += \"org.typelevel\" %% \"cats-core\" % \"2.12.0\" // latest\n",
            ),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    let scope = |p: &str| repo.facts(Ecosystem::Java, p).dependency_scope;
    assert_eq!(
        scope("org.example:legacy-test-kit"),
        Scope::DevOnly,
        "the dependency, not its exclusion"
    );
    assert_eq!(scope("log4j:log4j"), Scope::Direct, "an exclusion never makes a package dev");
    assert_eq!(
        scope("com.squareup.okhttp3:okhttp"),
        Scope::Direct,
        "`if (useLatest) {{` is not a test block"
    );
    assert_eq!(scope("org.typelevel:cats-core_2.13"), Scope::Direct, "`// latest` isn't `% Test`");
}
