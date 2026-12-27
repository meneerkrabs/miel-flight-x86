# miel-parity-replay/1

Eén formaat voor opname, replay en beoordeling. Code: `ci/flight_replay.py` (stdlib, puur).
Tests: `ci/test_flight_replay.py`.

## Opname (`ci/replay/<naam>.json`)

```json
{
  "format": "miel-parity-replay/1",
  "name": "hangar_tour",
  "canvas": {"width": 640, "height": 480, "grid": [32, 24]},
  "setup":    {"web": {"steps": []}, "native": {"steps": []}},
  "steps":    [{"id": "door_400_240", "input": {"type": "click", "x": 400, "y": 240}, "settle_ms": 2500}],
  "teardown": {"web": {"steps": []}}
}
```

Alleen gewone spelersinvoer, in 640x480-clientcoördinaten:

| type | velden |
|---|---|
| `wait` | `ms` |
| `key` | `key`, optioneel `hold_ms` |
| `type` | `text` (letters, cijfers, spaties; max 24) |
| `click` | `x`, `y` (alleen linkerknop) |
| `move` | `x`, `y` |
| `drag` | `from`, `to`, optioneel `steps` |

Stapvelden: `id` (uniek, en een contract: de beoordeling koppelt op naam), `settle_ms`,
`expect_view`, `label`, `layout`, `parts`, `when_view` (alleen in setup/teardown) en `align`
(alleen in `steps`: extra klikken die één build na de stap doet om na een bekend verschil weer in
dezelfde view te staan; niet beoordeeld, wel vermeld in het rapport).

`steps` voeren beide builds uit. `setup` en `teardown` zijn per build. De native setup wordt nu
door de login-diagnostiek in `ci/window.ps1` uitgevoerd, niet uit het bestand gelezen.
`window.ps1` kent `key.hold_ms` en `move`-zonder-reset nog niet; gebruik in gedeelde stappen
alleen `click`, `drag`, `wait`, `type` en `key` zonder `hold_ms`.

`regions` (bij een sleepstap): `[bron, doel, controle]`. Beide probes nemen rond elk punt 16x16
monsters in een vak van 64x64 en publiceren alleen hoeveel er veranderden (>32 op een kanaal).
Een vak telt als veranderd vanaf 26 van 256. Verandert het controlevak, dan is de uitslag ONBESLIST.
Beweegt alleen het web, dan ook: native invoer op dat punt is dan niet aangetoond.

`scan` (alleen uitgevoerd door de native probe, na de stap): `{"x": [..≤12], "y": [..≤12], "dy": -60}`. Vanaf elk
rasterpunt een korte sleep; gepubliceerd worden alleen punten waar het vak eromheen veranderde.
Stopt zodra het hele scherm wisselt. De scan verandert de stand van het origineel: stappen erna
zijn niet meer vergelijkbaar met het web.

## Observatie (wat één build publiceert)

```json
{"format": "miel-parity-replay/1", "kind": "observation", "build": "web",
 "recording": "hangar_tour", "recording_sha256": "<64 hex>", "phase": "steps",
 "run": {}, "steps": [
   {"id": "door_400_240", "input": {"type": "click", "x": 400, "y": 240},
    "before": {"view": "outside", "classes": {"green": 456}},
    "after":  {"view": "outside", "classes": {"green": 456}},
    "receipt": null}]}
```

Alleen tellingen (kleurklassen op een 32x24-raster), delta's, viewnamen en sleepstatussen.
Nooit pixels, teksten, geheimen of spelbestanden.

## Beoordeling (`latest.replay.json`)

`checks[]` met `id` (`<opname>:<stap>`), `status`, `detail`, `input`, `web`, `native`, `deviation`;
daarnaast `counts`, `recordings[]` (met run-URL en SHA), `stale_deviations`, `blockers`.

| status | betekenis |
|---|---|
| `OVEREEN` | beide builds gemeten en gelijk binnen de drempel (cosinus ≥ 0,95) |
| `AFWIJKING` | beide gemeten en verschillend |
| `ONBESLIST` | bewijs ontbreekt of views lopen niet gelijk; nooit een pass |
| `BEWUSTE_AFWIJKING` | een `AFWIJKING` die in `deviations.json` geregistreerd staat |

Grens: een kleurraster bewijst gelijke schermopbouw, geen pixel- of onderdeelgelijkheid.

## Bewuste afwijkingen (`ci/replay/deviations.json`)

```json
[{"id": "voorbeeld_id", "check": "door_400_240", "reason": "waarom bewust", "since": "2026-12-27"}]
```

Registreren is een besluit van de eigenaar, niet van de testagent. Niet meer waargenomen
registraties verschijnen als blokkade. Het register is nu leeg.

## Minimalisatie en regressie

- `minimise(steps, fails, max_attempts)`: deterministische delta-debugging tot 1-minimaal.
  `fails(subset)` moet zuiver zijn. `complete=false` betekent dat het budget op was.
- `signature(sample)`: grove foutsignatuur van één scherm, om "reproduceert nog" te beslissen.
- `minimise_report(...)`: vastlegging met digests en verwijderde stappen.
- `regression(oud, nieuw)`: per check `regressie`, `verbetering` of `gewijzigd`.

Nog niet gekoppeld: er is geen automatische uitvoerder die `fails` op de echte builds draait.
Elke poging zou een aparte CI-run zijn.
