# f5xc

A tenant-independent Agent Skill for F5 Distributed Cloud DNS, application delivery and WAAP. Use it with Codex or Claude Code to trace a hostname, investigate a blocked request, or preview a configuration change. This is an independent community project.

## Install

Install [uv](https://docs.astral.sh/uv/) and Node.js with npx, then run

```sh
npx skills add sokratisg/f5xc-skill -g
```

Select Codex and Claude Code as needed. For a local checkout use `npx skills add . -g`. The portable skill lives in [skills/f5xc](skills/f5xc/SKILL.md). Follow the [private profile and enrollment guide](skills/f5xc/references/usage.md). The first run downloads the Python dependencies.

## Security model

Each tenant has a private profile and native credential entry. The helper accepts standard F5 tenant console hosts only. It rejects redirects and uses named operations. Configuration reads filter sensitive fields but may contain internal data. Keep results local and review before sharing. Access to other programs running as your user depends on the OS keychain policy. Prefer a scoped F5 credential.

Writes require a preview, explicit human approval and an ownership check. The helper checks a digest and rereads state. Agents must enforce human approval. A user with local code execution can bypass that workflow. Test new workflows with synthetic resources. Never commit tenant data, exported logs or credentials.

## Offline tests

Run from the repository root with Python 3.11 or newer.

```sh
PYTHONPATH=skills/f5xc/scripts python3 -m unittest discover -s tests
```

Tests use synthetic data and mocked network and credential stores. See the [F5 Distributed Cloud API](https://docs.f5.com/api/) for product and entitlement requirements.

## License

[MIT + NO CLAUDE 1.0](LICENSE) is a source-available license. It excludes Anthropic, its affiliates and parties acting on their behalf. Independent users can still use the skill with Claude Code for their own purposes under section 2(c). This grants Anthropic no rights to retain the skill or use it for training or evaluation.

Earlier versions through [4e1a55c](https://github.com/sokratisg/f5xc-skill/blob/4e1a55cfa796fcfe2688662d0b6f893a92d0cd64/LICENSE) remain under MIT.
