# Lange sweeps en reductie

Code: `ci/sweep_reduce.py`, tests: `ci/test_sweep_reduce.py`, job `long-sweeps` in `web-replay.yml`.

- Vensters van 4, 5 of 6 invoeren (boot en vliegtuig), in batches van 250 stappen; harde limieten
  per batchreeks (90 s spelen), per spelproces (200 s), per job en per reductie.
- Startcondities: `rest` (net opgestegen, geen toets vastgehouden), `turned`, `pushed`; alleen gewone
  toetsinvoer. De vaste telemetrie uit `flight()` (negen seconden toetsen vast) draait niet vóór een
  sweep; `takeoff()` eindigt in de lucht en een test dwingt dat af.
- `Checkpoint` geeft `next_offset`; hervat met dezelfde `seed` en die `offset`.
- `Coverage` telt unieke vensters: werkelijk gespeeld / gepland in de gestarte batches / mogelijk.
- Defect = `pageerror`, `nonfinite` of `lost_access`. Crash of scènewissel is gewoon spel.
- Reductie speelt elke kandidaat in een vers proces met dezelfde startconditie en dezelfde
  signatuur. `1-minimaal` alleen na twee extra reproducties en twee niet-reproducties van elke
  enkele weglating; onbeslist telt niet als bewijs.
- Deur (400,240), native tegen web uit bestaande gepaarde runs:
  `python3 -B ci/sweep_reduce.py door <run-id> <run-id> <run-id>`.
- Native heeft geen automatische reductie.
