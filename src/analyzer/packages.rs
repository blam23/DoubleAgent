//! SC001: install commands naming a package one typo away from a popular one.

use regex::Regex;
use std::sync::LazyLock;

use super::typo_of;

/// Widely used npm packages, plus near neighbours that are real (preact next to react).
const NPM: &[&str] = &[
    "react",
    "preact",
    "react-dom",
    "lodash",
    "express",
    "axios",
    "chalk",
    "commander",
    "debug",
    "typescript",
    "webpack",
    "eslint",
    "tslint",
    "prettier",
    "moment",
    "dotenv",
    "request",
    "async",
    "underscore",
    "jquery",
    "angular",
    "svelte",
    "nodemon",
    "rollup",
    "esbuild",
    "vite",
    "vitest",
    "jest",
    "mocha",
    "chai",
    "sinon",
    "redux",
    "mobx",
    "graphql",
    "apollo-server",
    "mongoose",
    "sequelize",
    "prisma",
    "socket.io",
    "ws",
    "uuid",
    "nanoid",
    "yargs",
    "minimist",
    "inquirer",
    "glob",
    "rimraf",
    "mkdirp",
    "fs-extra",
    "cross-env",
    "concurrently",
    "husky",
    "lint-staged",
    "zod",
    "yup",
    "joi",
    "dayjs",
    "date-fns",
    "classnames",
    "styled-components",
    "tailwindcss",
    "postcss",
    "autoprefixer",
    "sass",
    "less",
    "nextjs",
    "next",
    "nuxt",
    "gatsby",
    "electron",
    "puppeteer",
    "playwright",
    "cheerio",
    "node-fetch",
    "got",
    "superagent",
    "body-parser",
    "cors",
    "helmet",
    "morgan",
    "passport",
    "jsonwebtoken",
    "bcrypt",
    "bcryptjs",
    "nodemailer",
    "openai",
    "@anthropic-ai/sdk",
    "anthropic",
    "langchain",
    "ethers",
    "web3",
    "colors",
    "color",
    "ora",
    "boxen",
    "semver",
    "ajv",
];

/// Widely used PyPI packages, with real near neighbours.
const PYPI: &[&str] = &[
    "requests",
    "numpy",
    "pandas",
    "django",
    "flask",
    "scipy",
    "matplotlib",
    "pytest",
    "setuptools",
    "urllib3",
    "boto3",
    "botocore",
    "certifi",
    "idna",
    "charset-normalizer",
    "python-dateutil",
    "pyyaml",
    "pyaml",
    "cryptography",
    "pydantic",
    "fastapi",
    "uvicorn",
    "sqlalchemy",
    "jinja2",
    "jinja",
    "click",
    "pillow",
    "beautifulsoup4",
    "selenium",
    "tensorflow",
    "torch",
    "torchvision",
    "transformers",
    "scikit-learn",
    "openai",
    "anthropic",
    "langchain",
    "colorama",
    "tqdm",
    "rich",
    "httpx",
    "aiohttp",
    "psycopg2",
    "psycopg2-binary",
    "pymongo",
    "redis",
    "celery",
    "paramiko",
    "docker",
    "kubernetes",
    "pytz",
    "wheel",
    "virtualenv",
    "black",
    "flake8",
    "mypy",
    "pylint",
    "isort",
    "poetry",
    "pipenv",
    "jupyter",
    "notebook",
    "ipython",
    "keras",
    "xgboost",
    "lightgbm",
    "seaborn",
    "plotly",
    "opencv-python",
    "nltk",
    "spacy",
    "gensim",
    "huggingface-hub",
    "datasets",
    "tokenizers",
    "accelerate",
    "diffusers",
    "streamlit",
    "gradio",
    "websockets",
    "websocket",
    "websocket-client",
    "attrs",
    "packaging",
    "pyparsing",
    "protobuf",
    "grpcio",
    "markdown",
    "markdown2",
    "lxml",
    "pyjwt",
    "bcrypt",
    "passlib",
    "python-dotenv",
    "dotenv",
    "typer",
    "loguru",
    "tenacity",
    "orjson",
    "ujson",
    "simplejson",
    "arrow",
    "pendulum",
    "faker",
];

static INSTALL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:(npm\s+(?:i|install|add)|pnpm\s+(?:add|i|install|dlx)|yarn\s+(?:global\s+)?(?:add|dlx)|npx|bunx|bun\s+(?:add|install|x))|(pip3?\s+install|python3?\s+-m\s+pip\s+install|uv\s+(?:add|pip\s+install|tool\s+install)|uvx|pipx\s+(?:install|run)))\s+([^\n`|;&>#]+)",
    )
    .unwrap()
});

/// Flags whose value is a path, URL or name other than a package (`-r requirements.txt`).
const VALUE_FLAGS: &[&str] = &[
    "-r",
    "--requirement",
    "-c",
    "--constraint",
    "-e",
    "--editable",
    "-t",
    "--target",
    "--prefix",
    "--root",
    "--src",
    "-i",
    "--index-url",
    "--extra-index-url",
    "-f",
    "--find-links",
    "--registry",
    "--cache",
    "-w",
    "--workspace",
    "-C",
    "--cwd",
    "--dir",
    "-p",
    "--python",
];

/// Package names from the arguments of an install command (flags and their values,
/// versions, URLs and paths dropped).
fn names(args: &str, npm: bool) -> Vec<String> {
    let mut skip_next = false;
    args.split_whitespace()
        .filter(|t| {
            let value = std::mem::replace(&mut skip_next, false);
            if t.starts_with('-') {
                skip_next = VALUE_FLAGS.contains(t);
                return false;
            }
            !value
        })
        .take(8)
        .filter_map(|t| {
            let t = t.trim_matches(['"', '\'', ',']);
            let name = if npm {
                // @scope/name@1.2 or name@1.2
                match t.strip_prefix('@') {
                    Some(rest) => format!("@{}", rest.split('@').next().unwrap_or("")),
                    None => t.split('@').next().unwrap_or("").to_string(),
                }
            } else {
                t.split(['=', '<', '>', '~', '!', '[', ';']).next().unwrap_or("").to_string()
            };
            let name = name.to_ascii_lowercase();
            let plain = name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.@/".contains(c));
            (plain && !name.contains(':') && !name.starts_with('.') && (name.starts_with('@') || !name.contains('/'))).then_some(name)
        })
        .collect()
}

/// The popular package `name` imitates, if any.
fn squats(name: &str, npm: bool) -> Option<&'static str> {
    let list = if npm { NPM } else { PYPI };
    let norm = |s: &str| s.replace('_', "-");
    let n = norm(name);
    if name.len() < 5 || list.iter().any(|p| norm(p) == n) {
        return None;
    }
    list.iter().copied().find(|p| p.len() >= 5 && typo_of(&n, &norm(p)))
}

/// (package, popular package it imitates, byte offset) for each install argument on `line`.
pub(super) fn typosquats(line: &str) -> Vec<(String, &'static str, usize)> {
    let mut out = Vec::new();
    for c in INSTALL_RE.captures_iter(line) {
        let npm = c.get(1).is_some();
        let cmd = c
            .get(1)
            .or_else(|| c.get(2))
            .map_or(String::new(), |m| m.as_str().to_ascii_lowercase());
        // npx, dlx, uvx and friends take one package; the rest are that program's arguments.
        let runner = ["npx", "bunx", "dlx", "bun x", "uvx", "pipx run"].iter().any(|r| cmd.contains(r));
        let args = c.get(3).unwrap();
        for n in names(args.as_str(), npm).into_iter().take(if runner { 1 } else { usize::MAX }) {
            if let Some(p) = squats(&n, npm) {
                out.push((n, p, args.start()));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_names() {
        assert_eq!(
            names("-D @types/node lodash@4.17.21 ./local https://x.io/p.tgz", true),
            ["@types/node", "lodash"]
        );
        assert_eq!(
            names("--upgrade requests==2.31 'numpy>=1.26' -r req.txt", false),
            ["requests", "numpy"]
        );
    }

    #[test]
    fn typosquats() {
        assert_eq!(squats("lodahs", true), Some("lodash"));
        assert_eq!(squats("expresss", true), Some("express"));
        assert_eq!(squats("reqeusts", false), Some("requests"));
        assert_eq!(squats("colourama", false), Some("colorama"));
        assert_eq!(squats("python_dateutil", false), None);
        assert_eq!(squats("preact", true), None);
        assert_eq!(squats("tslint", true), None);
        assert_eq!(squats("left-pad", true), None);
        for (n, npm) in [
            ("pyaml", false),
            ("markdown2", false),
            ("jinja", false),
            ("websocket", false),
            ("color", true),
        ] {
            assert_eq!(squats(n, npm), None, "{n} is a real package");
        }
        assert!(super::typosquats("pip install -r requets.txt -c constraints.txt flask").is_empty());
        assert!(super::typosquats("npm i --prefix ./expresss lodash").is_empty());
    }
}
