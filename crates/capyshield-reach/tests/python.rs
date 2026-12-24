mod common;

use capyshield_reach::*;
use common::*;

#[test]
fn python_facts() {
    let dir = fixture(
        "python",
        &[
            (
                "pyproject.toml",
                "[project]\nname='app'\ndependencies=['PyYAML>=6', 'requests[socks]~=2.31', 'Pillow']\n[dependency-groups]\ndev=['pytest>=8']\n",
            ),
            (
                "uv.lock",
                "version = 1\n[[package]]\nname = \"pyyaml\"\n[[package]]\nname = \"urllib3\"\n[[package]]\nname = \"pytest\"\n",
            ),
            ("app/main.py", "import os, yaml\nfrom PIL import Image\nfrom . import util\n"),
            ("tests/test_main.py", "import requests\nimport pytest\n"),
        ],
    );
    let repo = analyze(&dir, &[], &["python".into()]).unwrap();
    let y = repo.facts(Ecosystem::Python, "PyYAML");
    assert_eq!((y.dependency_scope, y.in_lockfile, y.imported_in_prod), (Scope::Direct, true, true));
    assert!(repo.facts(Ecosystem::Python, "pillow").imported_in_prod);
    let r = repo.facts(Ecosystem::Python, "requests");
    assert_eq!((r.dependency_scope, r.imported_in_prod), (Scope::Direct, false));
    assert_eq!(repo.facts(Ecosystem::Python, "pytest").dependency_scope, Scope::DevOnly);
    assert_eq!(repo.facts(Ecosystem::Python, "urllib3").dependency_scope, Scope::Transitive);
}

#[test]
fn python_tool_coverage() {
    let dir = fixture(
        "python-tools",
        &[
            (
                "pyproject.toml",
                "[project]\nname = \"app\"\ndependencies = [\"httpx>=0.27\"]\n\n[tool.hatch.envs.default]\ndependencies = [\"pytest\", \"coverage[toml]\"]\n\n[tool.hatch.envs.lint]\nextra-dependencies = [\"ruff\"]\n\n[tool.pdm.dev-dependencies]\ntest = [\"pytest-cov\"]\n\n[tool.rye]\ndev-dependencies = [\"mypy\"]\n\n[tool.flit.metadata]\nrequires = [\"click\"]\n",
            ),
            (
                "pdm.lock",
                "[[package]]\nname = \"httpx\"\ngroups = [\"default\"]\n\n[[package]]\nname = \"anyio\"\ngroups = [\"default\"]\n\n[[package]]\nname = \"pluggy\"\ngroups = [\"test\"]\n",
            ),
            (
                "pylock.toml",
                "lock-version = \"1.0\"\n\n[[packages]]\nname = \"idna\"\nversion = \"3.7\"\n",
            ),
            ("svc/Pipfile", "[packages]\nrequests = \"*\"\n\n[dev-packages]\nblack = \"*\"\n"),
            ("svc/Pipfile.lock", r#"{"default":{"urllib3":{}},"develop":{"pathspec":{}}}"#),
            (
                "legacy/setup.cfg",
                "[metadata]\nname = legacy\n\n[options]\ninstall_requires =\n    Jinja2>=3\n    markupsafe\ntests_require = nose\n\n[options.extras_require]\nyaml = PyYAML\n",
            ),
            (
                "legacy/setup.py",
                "from setuptools import setup\nsetup(install_requires=['boto3>=1.34', \"botocore\"], tests_require=['moto'])\n",
            ),
            (
                "environment.yml",
                "name: app\ndependencies:\n  - python=3.12\n  - conda-forge::numpy=1.26\n  - pip:\n    - torch==2.4\n",
            ),
            ("requirements/base.in", "fastapi\n"),
            ("requirements/dev.in", "ipython\n"),
            ("requirements/lint.txt", "flake8\n"),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    let scope = |p: &str| repo.facts(Ecosystem::Python, p).dependency_scope;
    for p in [
        "httpx",
        "click",
        "requests",
        "jinja2",
        "markupsafe",
        "pyyaml",
        "boto3",
        "botocore",
        "numpy",
        "torch",
        "fastapi",
    ] {
        assert_eq!(scope(p), Scope::Direct, "{p}");
    }
    for p in [
        "pytest",
        "coverage",
        "ruff",
        "pytest-cov",
        "mypy",
        "black",
        "nose",
        "moto",
        "ipython",
        "flake8",
        "pluggy",
        "pathspec",
    ] {
        assert_eq!(scope(p), Scope::DevOnly, "{p}");
    }
    for p in ["anyio", "idna", "urllib3"] {
        assert_eq!(scope(p), Scope::Transitive, "{p}");
    }
    assert_eq!(scope("python"), Scope::NotFound, "conda's python is the interpreter");
}

#[test]
fn requirements_dev_words_are_whole_words() {
    let dir = fixture(
        "python-reqs",
        &[
            ("requirements-docker.txt", "gunicorn\n"),
            ("requirements-latest.txt", "flask\n"),
            ("requirements_test.txt", "pytest\n"),
        ],
    );
    let repo = analyze(&dir, &[], &all()).unwrap();
    let scope = |p: &str| repo.facts(Ecosystem::Python, p).dependency_scope;
    assert_eq!(scope("gunicorn"), Scope::Direct, "docker isn't doc");
    assert_eq!(scope("flask"), Scope::Direct, "latest isn't test");
    assert_eq!(scope("pytest"), Scope::DevOnly);
}
