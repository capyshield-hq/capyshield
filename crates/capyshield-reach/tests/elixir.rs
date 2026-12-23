mod common;

use capyshield_reach::*;
use common::*;

#[test]
fn elixir_facts() {
    let dir = fixture(
        "elixir",
        &[
            (
                "mix.exs",
                "defp deps do\n  [\n    {:phoenix, \"~> 1.7\"},\n    {:credo, \"~> 1.7\", only: [:dev, :test], runtime: false},\n    {:ex_machina, \"~> 2.7\", only: :test},\n    {:telemetry, \"~> 1.0\", only: [:dev, :prod]}\n  ]\nend\n",
            ),
            (
                "mix.lock",
                "%{\n  \"phoenix\": {:hex, :phoenix, \"1.7.14\"},\n  \"plug\": {:hex, :plug, \"1.16.0\"},\n}\n",
            ),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert_eq!(
        fact(&repo, Ecosystem::Elixir, "phoenix"),
        (Scope::Direct, false, false),
        "scope only"
    );
    assert_eq!(fact(&repo, Ecosystem::Elixir, "credo").0, Scope::DevOnly);
    assert_eq!(fact(&repo, Ecosystem::Elixir, "ex_machina").0, Scope::DevOnly);
    assert_eq!(fact(&repo, Ecosystem::Elixir, "telemetry").0, Scope::Direct, "only: includes :prod");
    assert_eq!(fact(&repo, Ecosystem::Elixir, "plug").0, Scope::Transitive);
}
