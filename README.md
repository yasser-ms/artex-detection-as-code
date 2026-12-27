# Detecting ARTEX: Behaviour-Based Sigma Rules

My work from a TryHackMe room about ARTEX, an AI-powered attack framework.

In the lab, a fictional company, Mizan Chain, has five draft Sigma rules that
rely on artifacts such as IP addresses, user agents and table names. An AI agent
can change these on every run, so I rewrite each rule to detect behaviour instead.

Each rule must pass a syntax check, conversion to ES|QL, validation against the
lab data (80% minimum) and an automated red team test.

| PR | Detection | Status |
|---|---|---|
| 1 | SQL injection through the transfer tracking page | Done |
| 2 | Machine-speed login burst against the admin area | To do |
| 3 | IIS worker process starting a command interpreter | To do |
| 4 | Burst of different discovery tools on one host | To do |
| 5 | Code execution on Azure virtual machines | To do |

For each rule, I explain the original weakness, the failed bypass attempts,
how I found the cause and the final version.

> For learning purposes. The scenario, data and original draft rules come from
> TryHackMe. Test and tune these rules before using them elsewhere.
