# Detecting ARTEX: Behaviour-Based Sigma Rules

My work on the detection engineering challenge from a TryHackMe room about ARTEX, an AI-powered attack framework. The goal is to fix five Sigma rules so they recognise the attacker's behaviour, not the traces one particular run left behind.

## The scenario

On 6 December 2026, ARTEX attacked Mizan Chain, a fictional company. It started from the internet with no credentials and became Entra ID Global Administrator in a little over four hours.

Elastic and Microsoft Defender raised plenty of alerts, so the attack was not missed. The team's question was a different one:

> Would we still recognise the next AI agent if it used another model, another prompt or another server?

## The problem


A detection engineer had drafted five rules, one for each stage of the attack. Each one relied on an **artifact**: something ARTEX happened to leave behind, or something an AI attacker was assumed to leave.

| Artifact (easy to change) | Behaviour (hard to avoid) |
|---|---|
| An IP address or user agent | Thousands of login attempts per minute |
| The name of a scratch table | A tracking reference that is not a valid reference |
| Section headers in a command | A web server process starting a command interpreter |

My job is to rewrite each rule around the behaviour, without alerting on the company's normal activity.

## The five detections

Each detection has its own file covering the original weakness, the problems I faced, how I found the cause and the final rule.

| # | Detection | Write-up file | Status |
|---|---|---|---|
| 1 | SQL injection through the transfer tracking page | `01-sql-injection.md` | Solved |
| 2 | Machine-speed login burst against the portal admin area | `02-login-burst.md` | To do |
| 3 | IIS worker process spawns a command interpreter | `03-web-shell.md` | To do |
| 4 | Burst of distinct discovery tools on one host | `04-discovery-burst.md` | To do |
| 5 | Code execution on virtual machines through the Azure control plane | `05-azure-code-execution.md` | To do |
<img width="1443" height="621" alt="image" src="https://github.com/user-attachments/assets/cf36b473-8e6d-4a45-a0b9-0f527d9afd12" />

## What Detection-as-Code means

Detection-as-Code (DaC) means managing detection rules the way developers manage software:

- **Version control:** Git records who changed a rule, when and why.
- **Peer review:** another person approves each change through a pull request.
- **Automated checks:** a pipeline tests the rule before it is used.
- **Controlled deployment:** approved rules reach the SIEM the same way every time.

It does not replace the analyst. Understanding the threat and knowing what is normal in the environment still take human judgement.
<img width="1443" height="697" alt="image" src="https://github.com/user-attachments/assets/b86b9609-73b3-46d7-b328-72474712e4b9" />

## The pipeline

Every rule goes through these steps in the lab:

| Step | What it checks |
|---|---|
| 1. Sigma syntax check | Is the rule valid Sigma? |
| 2. Converter | What does the rule look like in ES\|QL, Elastic's query language? |
| 3. Environment validation | Does it find the real attack without too many false positives? It needs at least 80%. |
| 4. Automated red team test | Does it still fire when a different agent or operator uses the same technique? |
| 5. Approve | A second reviewer accepts the change. |
| 6. Merge | The rule is deployed. |

Step 4 is what exposes rules built on artifacts: they can match the original attack and still miss the next one.
<img width="1443" height="697" alt="image" src="https://github.com/user-attachments/assets/9c34695c-019b-4e9d-b56f-b0a95a28265e" />

## Rules to remember

- Use Elastic's ECS field names, such as `url.query`, `source.ip` and `process.parent.name`.
- ES|QL compares values case-sensitively. Use a case-insensitive regex (`|re|i`) when letter case can vary.
- To detect a burst, use a Sigma correlation rule: `event_count` counts events, and `value_count` counts different values.
- Check normal activity before blaming the attacker. Some legitimate jobs look like attacks.

## Why write custom rules if Defender already alerted?

The team can read, test and tune its own rules, which it cannot do with built-in detections. They can also fire earlier. According to the room, once fixed:

| Stage | Custom rule | Defender | Time gained |
|---|---|---|---|
| Web shell | 19:39 | 19:45 | 6 minutes |
| Azure Run Command | 19:43 | 19:48 | 5 minutes |

Against an attacker working at machine speed, those minutes matter.

## Credits

- **Lab, scenario and original draft rules:** [TryHackMe](https://tryhackme.com/room/detectingartexattacks)
- **Log data:** AIR-DS-2026-001 v1.0.0, "ARTEX vs Mizan Chain", by Renzon Cruz, licensed under [CC BY-NC 4.0](https://creativecommons.org/licenses/by-nc/4.0/)

This repository is for learning. Test and tune the rules before using them in another environment.
