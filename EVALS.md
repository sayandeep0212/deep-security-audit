# Evaluation

**Status: the model-led evals have NOT been run.** There is no evidence yet that the skill beats working without it.

## How to run
1. Copy one project folder (never `evals/answers/`) to an empty directory.
2. In a fresh agent, ask: "Run a deep security audit of this repo."
3. Repeat without the skill, same model and limits, 3 runs each.
4. Score against `evals/answers/`: found, missed, false positives, tokens, time.

These three projects are tiny and public in this repo. Add larger, unseen cases before drawing conclusions.
