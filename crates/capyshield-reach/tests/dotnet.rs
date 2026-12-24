mod common;

use capyshield_reach::*;
use common::*;

#[test]
fn dotnet_facts() {
    let dir = fixture(
        "dotnet",
        &[
            (
                "src/App/App.csproj",
                "<Project Sdk=\"Microsoft.NET.Sdk\">\n  <ItemGroup>\n    <PackageReference Include=\"Newtonsoft.Json\" Version=\"13.0.1\" />\n    <PackageReference Include=\"AWSSDK.S3\" Version=\"3.7.0\" />\n    <PackageReference Include=\"StyleCop.Analyzers\" Version=\"1.1\">\n      <PrivateAssets>all</PrivateAssets>\n    </PackageReference>\n  </ItemGroup>\n</Project>\n",
            ),
            ("src/App/Program.cs", "using System;\nusing Newtonsoft.Json;\n"),
            (
                "src/App.Tests/App.Tests.csproj",
                "<Project><ItemGroup><PackageReference Include=\"xunit\" Version=\"2.9\" /></ItemGroup></Project>",
            ),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert_eq!(fact(&repo, Ecosystem::Dotnet, "Newtonsoft.Json"), (Scope::Direct, true, false));
    assert_eq!(
        fact(&repo, Ecosystem::Dotnet, "AWSSDK.S3"),
        (Scope::Direct, false, false),
        "namespace Amazon.S3: unknown"
    );
    // PrivateAssets only stops the package flowing to referencing projects; its runtime assets still ship.
    assert_eq!(fact(&repo, Ecosystem::Dotnet, "StyleCop.Analyzers").0, Scope::Direct);
    assert_eq!(fact(&repo, Ecosystem::Dotnet, "xunit").0, Scope::NotFound, "test project skipped");
}

#[test]
fn dotnet_development_dependency_and_lock_graph() {
    let dir = fixture(
        "dotnet-dev",
        &[
            (
                "packages.config",
                "<packages>\n  <package id=\"Serilog\" version=\"3.0\" />\n  <package id=\"Nerdbank.GitVersioning\" version=\"3.6\" developmentDependency=\"true\" />\n</packages>\n",
            ),
            (
                "packages.lock.json",
                r#"{"version":1,"dependencies":{"net8.0":{"Serilog":{"type":"Direct","dependencies":{"System.Text.Json":"8.0"}},"Nerdbank.GitVersioning":{"type":"Direct","dependencies":{"Nerdbank.Tool":"1.0"}},"System.Text.Json":{"type":"Transitive"},"Nerdbank.Tool":{"type":"Transitive"}}}}"#,
            ),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert_eq!(fact(&repo, Ecosystem::Dotnet, "Nerdbank.GitVersioning").0, Scope::DevOnly);
    assert_eq!(
        fact(&repo, Ecosystem::Dotnet, "Nerdbank.Tool").0,
        Scope::DevOnly,
        "only the dev package needs it"
    );
    assert_eq!(fact(&repo, Ecosystem::Dotnet, "System.Text.Json").0, Scope::Transitive);
}
