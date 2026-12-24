mod common;

use capyshield_reach::*;
use common::*;

#[test]
fn ruby_facts() {
    let gemfile = "source 'https://rubygems.org'\n\ngem 'rails', '~> 7.2'\ngem 'nokogiri', require: false\ngem \"google-cloud-storage\"\ngem 'pry', group: :development\n\ngroup :development, :test do\n  gem 'rspec-rails'\nend\n\ngroup :production do\n  gem 'pg'\nend\n";
    let lock = "GEM\n  remote: https://rubygems.org/\n  specs:\n    rails (7.2.0)\n      actionpack (= 7.2.0)\n    actionpack (7.2.0)\n\nPLATFORMS\n  ruby\n";
    let plain = fixture(
        "ruby-plain",
        &[
            ("Gemfile", gemfile),
            ("Gemfile.lock", lock),
            ("lib/upload.rb", "require \"google/cloud/storage\"\nrequire_relative 'x'\n"),
        ],
    );
    let repo = analyze(&plain, &[], &all()).unwrap();
    assert_eq!(fact(&repo, Ecosystem::Ruby, "google-cloud-storage"), (Scope::Direct, true, true));
    assert_eq!(fact(&repo, Ecosystem::Ruby, "rails"), (Scope::Direct, false, true));
    assert_eq!(fact(&repo, Ecosystem::Ruby, "rspec-rails").0, Scope::DevOnly);
    assert_eq!(fact(&repo, Ecosystem::Ruby, "pry").0, Scope::DevOnly);
    assert_eq!(fact(&repo, Ecosystem::Ruby, "pg").0, Scope::Direct, "production group is prod");
    assert_eq!(fact(&repo, Ecosystem::Ruby, "actionpack").0, Scope::Transitive);

    let rails = fixture(
        "ruby-rails",
        &[
            ("Gemfile", gemfile),
            ("config/application.rb", "require_relative 'boot'\nBundler.require(*Rails.groups)\n"),
        ],
    );
    let repo = analyze(&rails, &[], &all()).unwrap();
    assert_eq!(
        fact(&repo, Ecosystem::Ruby, "rails"),
        (Scope::Direct, true, true),
        "Bundler.require loads it"
    );
    assert_eq!(
        fact(&repo, Ecosystem::Ruby, "nokogiri"),
        (Scope::Direct, false, true),
        "require: false"
    );
}

#[test]
fn gemspec_facts() {
    let dir = fixture(
        "gemspec",
        &[(
            "mygem.gemspec",
            "Gem::Specification.new do |s|\n  s.add_dependency \"faraday\", \"~> 2.0\"\n  s.add_runtime_dependency('nokogiri')\n  s.add_development_dependency \"rspec\"\nend\n",
        )],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert_eq!(repo.facts(Ecosystem::Ruby, "faraday").dependency_scope, Scope::Direct);
    assert_eq!(repo.facts(Ecosystem::Ruby, "nokogiri").dependency_scope, Scope::Direct);
    assert_eq!(repo.facts(Ecosystem::Ruby, "rspec").dependency_scope, Scope::DevOnly);
}

#[test]
fn gemfile_comments_and_production_group() {
    let gemfile = "group :development do # tools\n  gem 'pry'\nend # dev tools\n\ngem 'rails'\n\ngroup :production do\n  gem 'pg'\nend\n";
    let lock = "GEM\n  specs:\n    rails (7.2.0)\n      actionpack (= 7.2.0)\n    pry (0.14.2)\n      coderay\n    coderay (1.1.3)\n    actionpack (7.2.0)\n";
    let dir = fixture(
        "ruby-edge",
        &[
            ("Gemfile", gemfile),
            ("Gemfile.lock", lock),
            ("config/application.rb", "Bundler.require(*Rails.groups)\n"),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    assert_eq!(
        fact(&repo, Ecosystem::Ruby, "rails"),
        (Scope::Direct, true, true),
        "`end # comment` closed the group"
    );
    assert_eq!(
        fact(&repo, Ecosystem::Ruby, "pg"),
        (Scope::Direct, true, true),
        "production gems are required"
    );
    assert_eq!(fact(&repo, Ecosystem::Ruby, "pry").0, Scope::DevOnly);
    assert_eq!(fact(&repo, Ecosystem::Ruby, "coderay").0, Scope::DevOnly, "reached only from pry");
    assert_eq!(fact(&repo, Ecosystem::Ruby, "actionpack").0, Scope::Transitive);
}
