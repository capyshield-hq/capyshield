mod common;

use capyshield_reach::*;
use common::*;

#[test]
fn kotlin_gradle_facts() {
    let dir = fixture(
        "kotlin",
        &[
            (
                "gradle/libs.versions.toml",
                "[versions]\nokhttp = \"4.12.0\"\n\n[libraries]\nokhttp = { module = \"com.squareup.okhttp3:okhttp\", version.ref = \"okhttp\" }\nandroidx-core-ktx = { group = \"androidx.core\", name = \"core-ktx\", version = \"1.13.1\" }\nturbine = \"app.cash.turbine:turbine:1.1.0\"\nunused-lib = \"com.example:unused:1.0\"\n\n[plugins]\nandroid = { id = \"com.android.application\", version = \"8.5\" }\n",
            ),
            (
                "app/build.gradle.kts",
                "plugins {\n    alias(libs.plugins.android)\n}\n\ndependencies {\n    implementation(libs.okhttp)\n    implementation(libs.androidx.core.ktx)\n    implementation(kotlin(\"reflect\"))\n    testImplementation(libs.turbine)\n    debugImplementation(\"com.squareup.leakcanary:leakcanary-android:2.14\")\n    ksp(\"com.google.dagger:dagger-compiler:2.51\")\n}\n",
            ),
            (
                "shared/build.gradle.kts",
                "kotlin {\n    sourceSets {\n        commonMain.dependencies {\n            implementation(\"io.ktor:ktor-client-core:2.3.12\")\n        }\n        commonTest.dependencies {\n            implementation(kotlin(\"test\"))\n            implementation(\"io.kotest:kotest-assertions-core:5.9.1\")\n        }\n        val jvmTest by getting {\n            dependencies {\n                implementation(\"io.mockk:mockk:1.13.12\")\n            }\n        }\n    }\n}\n",
            ),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    let scope = |p: &str| repo.facts(Ecosystem::Java, p).dependency_scope;
    for p in [
        "com.squareup.okhttp3:okhttp",
        "androidx.core:core-ktx",
        "org.jetbrains.kotlin:kotlin-reflect",
        "io.ktor:ktor-client-core",
    ] {
        assert_eq!(scope(p), Scope::Direct, "{p}");
    }
    for p in [
        "app.cash.turbine:turbine",
        "com.squareup.leakcanary:leakcanary-android",
        "com.google.dagger:dagger-compiler",
        "org.jetbrains.kotlin:kotlin-test",
        "io.kotest:kotest-assertions-core",
        "io.mockk:mockk",
    ] {
        assert_eq!(scope(p), Scope::DevOnly, "{p}");
    }
    assert_eq!(
        scope("com.example:unused"),
        Scope::NotFound,
        "in the catalog, used by no build file"
    );
}
