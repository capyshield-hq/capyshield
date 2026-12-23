mod common;

use capyshield_reach::*;
use common::*;

#[test]
fn sbt_facts() {
    let dir = fixture(
        "scala",
        &[(
            "build.sbt",
            "libraryDependencies ++= Seq(\n  \"com.typesafe.akka\" %% \"akka-actor\" % \"2.8.5\",\n  \"org.scalatest\" %% \"scalatest\" % \"3.2.19\" % Test,\n  \"com.h2database\" % \"h2\" % \"2.2.224\" % \"test\"\n)\n",
        )],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    let scope = |p: &str| repo.facts(Ecosystem::Java, p).dependency_scope;
    assert_eq!(
        scope("com.typesafe.akka:akka-actor_2.13"),
        Scope::Direct,
        "scanners report the Scala suffix"
    );
    assert_eq!(scope("org.scalatest:scalatest_3"), Scope::DevOnly);
    assert_eq!(scope("com.h2database:h2"), Scope::DevOnly);
}
