# Floorplan

[Floorplan](https://github.com/haydenschmitty/floorplan) draws an interactive,
plain-English map of this repository: its parts, files, entry points and the
imports between them. It supplements the written docs in `docs/`. Where they
disagree, the code wins, then the written docs, then the map.

This folder is the committed entry point, in the same place in every repo
(`docs/floorplan/`). The map itself is generated locally and is not committed.

| Path              | What                                                                                          | Committed |
| ----------------- | --------------------------------------------------------------------------------------------- | --------- |
| `floorplan/`      | The generated map (`index.html`, `architecture.json`, `descriptions/`). The plugin fixes this location and ignores it in git. | No        |
| `docs/floorplan/` | This README: how to install, refresh and use the map here.                                    | Yes       |

## Install (once per machine)

```bash
claude plugin marketplace add haydenschmitty/floorplan
```

```bash
claude plugin install floorplan@floorplan
```

Start a new session afterwards. Needs Node.js 18+; no API keys.

## Use

- No map yet: ask "Make me a floorplan of this app."
- After a change that adds, removes or moves modules or entry points: ask
  "Update the floorplan." Only changed files are re-read.
- Describe this repository only. Do not scan sibling repositories or include
  environment or credential files.
- The map is a navigation aid. Its Health view lists leads, not a security
  audit; do not share it outside the team.
