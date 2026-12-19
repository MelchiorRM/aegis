"""Generate shortcut_s2.ipynb: the S2 window ablation, one stage per run, with the package source and the
committed registration record embedded.

Rebuild after changing anything in src/ or docs/preregistration/shortcut_s2.json; a test checks that.

    .venv/bin/python notebooks/build_shortcut_s2_notebook.py
"""

from __future__ import annotations

import hashlib
import importlib.util
from pathlib import Path

import nbformat
from nbformat.v4 import new_code_cell, new_markdown_cell, new_notebook

OUTPUT = Path(__file__).with_name("shortcut_s2.ipynb")
ROOT = Path(__file__).resolve().parents[1]
REGISTRATION = ROOT / "docs" / "preregistration" / "shortcut_s2.json"

_spec = importlib.util.spec_from_file_location("build_notebook", Path(__file__).with_name("build_notebook.py"))
base = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(base)

INTRO = """\
# Aegis shortcut investigation S2: TCP window ablation

This notebook runs **one stage** of the registered S2 protocol (`docs/preregistration/shortcut_s2.md`) on the
improved CICIDS2017 release. Each stage refuses to start unless:
- the code is the frozen Config A and the S2 identity named in the signed identity addendum;
- the stage is authorized in the registration record embedded below (the committed
  `docs/preregistration/shortcut_s2.json`).

| Stage | What it runs |
| --- | --- |
| `calibration` | seed 0, reference variant, the 4 held-out families, timed |
| `main` | every seed, held-out family and variant |
| `rerun` | reference and `cause_only` again, compared exactly |
| `report` | the tables of section 6; fits nothing |

Which stages are authorized is printed by the registration-record cell below; the guard decides.

**Before you start:** S2 is registered to run on the local machine, as Config B ran (section 10); keep the host
from sleeping during a stage. Put the improved CICIDS2017 release (`monday.csv` to
`friday.csv`) under `DATA_ROOT`, as for the Config A run. UNSW-NB15 is not needed.

**Running it:** set `STAGE` in the settings cell (default `calibration`) and use *Run all*. Keep the same
`OUTPUT_DIR` for every stage: each stage needs the earlier ones, and finished folds are kept, so a stopped session
continues where it stopped.

**Sending results back:** return this notebook with its outputs, plus `aegis_shortcut_s2_<stage>.zip` from the last
cell. Neither contains any traffic rows.
"""

_folder = "results/config_a_improved"
if base.SETTINGS.count(_folder) != 4:
    raise ValueError("The base settings cell changed; review the output folder replacement")
SETTINGS = base.SETTINGS.replace(_folder, "results/shortcut_s2") + """
# The registered seeds (protocol.FOLD_SEEDS); the runner refuses others.
SEEDS = [0, 1, 2, 3, 4]
STAGE = os.environ.get('AEGIS_S2_STAGE', 'calibration')
if STAGE not in ('calibration', 'main', 'rerun', 'report'):
    raise ValueError(f'STAGE must be calibration, main, rerun or report, not {STAGE!r}')
# Only the report reads Config B's results, for the replication check (section 8). Optional.
CONFIG_B_RESULTS = os.environ.get('AEGIS_CONFIG_B_RESULTS', os.path.join(os.path.dirname(OUTPUT_DIR), 'config_b', 'results.csv'))
print('STAGE      ', STAGE)
"""


def registration_cell():
    text = REGISTRATION.read_text(encoding="utf-8")
    if "'''" in text:
        raise ValueError("the registration record contains ''' and cannot be embedded")
    sha = hashlib.sha256(text.encode()).hexdigest()
    code = (
        "#@title S2 registration record (generated from docs/preregistration/shortcut_s2.json; do not edit here)\n"
        "import hashlib, json\n\n"
        f"REGISTRATION_SHA256 = {sha!r}\n"
        f"REGISTRATION_TEXT = r'''{text}'''\n"
        "assert hashlib.sha256(REGISTRATION_TEXT.encode()).hexdigest() == REGISTRATION_SHA256, 'the record was edited'\n"
        "registration_path = source_root / 'shortcut_s2_registration.json'\n"
        "registration_path.write_text(REGISTRATION_TEXT, encoding='utf-8')\n"
        "record = json.loads(REGISTRATION_TEXT)\n"
        "print('Registration record sha256', REGISTRATION_SHA256[:16])\n"
        "print('Identity addendum:', record['identity_addendum'].get('s2_identity'), 'signed',\n"
        "      record['identity_addendum'].get('signed_utc'))\n"
        "for grant in record['stage_authorizations']:\n"
        "    print(f\"Authorization {grant['number']}: {grant['stages']} at {grant['authorized_utc']}\")\n"
    )
    return new_code_cell(code, metadata={"cellView": "form", "jupyter": {"source_hidden": True}})


DEPENDENCIES = base.DEPENDENCIES.replace(", 'torch': 'torch'", "")
ENVIRONMENT = (base.ENVIRONMENT
               .replace("import numpy, pandas, scipy, sklearn, torch", "import numpy, pandas, scipy, sklearn")
               .replace("AE_DEVICE = 'cuda' if torch.cuda.is_available() else 'cpu'\n", "")
               .replace("print(f'torch        {torch.__version__}')\n", "")
               .replace("print(f'ae_device    {AE_DEVICE}')\n", "")
               .replace("lower MAX_TRAIN_PER_FAMILY '\n          'and use a new OUTPUT_DIR.", "S2 settings are registered "
                        "and must not be lowered; Config B ran this workload at about 7 GB.'\n          '"))
for _gone in ("torch", "AE_DEVICE"):
    if _gone in DEPENDENCIES + ENVIRONMENT:
        raise ValueError("The base dependency or environment cell changed; review the torch removal")

LOCATE = """\
from aegis.config import AutoencoderConfig, BaselineConfig, DatasetConfig, RandomForestConfig
from aegis.data.loaders import locate_data

located = locate_data(DATA_ROOT) if os.path.isdir(DATA_ROOT) else {}
if 'cicids2017_improved' not in located:
    raise FileNotFoundError(f'Could not find the improved CICIDS2017 release under {DATA_ROOT}. See the first cell.')
print('cicids2017_improved:', located['cicids2017_improved'])

# Config A's settings (configs/baseline.yaml). Both datasets stay listed, because the frozen identity lists both;
# S2 loads only the improved CICIDS2017 release, so the UNSW-NB15 path is never read. Paths and n_jobs are not
# part of the identity.
config = BaselineConfig(
    datasets=(
        DatasetConfig(kind='cicids2017_improved', path=str(located['cicids2017_improved']), drop_columns=('Dst Port',)),
        DatasetConfig(kind='unsw_nb15', path=str(located.get('unsw_nb15', 'not used by S2'))),
    ),
    seeds=tuple(SEEDS), cross_dataset=False, val_fraction=0.2, test_fraction=0.2,
    max_train_per_family=MAX_TRAIN_PER_FAMILY, min_family_count=MIN_FAMILY_COUNT,
    target_fprs=TARGET_FPRS, attack_prevalences=ATTACK_PREVALENCES,
    rf=RandomForestConfig(n_estimators=100, max_depth=20, min_samples_leaf=2, n_jobs=cpus),
    autoencoder=AutoencoderConfig(device='cpu'),
)
"""

GUARD = """\
from aegis.frozen import frozen_digest, verify_config_a
from aegis.shortcut_s2 import identity

verify_config_a(config)  # raises unless this is the frozen Config A
print('Config A identity', frozen_digest())
print('S2 identity      ', identity.digest())
# Default-deny: raises PermissionError unless the stage is authorized for this exact S2 identity.
approvals = identity.authorization(STAGE, registration_path)
print(f'Stage {STAGE} is authorized. Compute stop: {approvals["stop_at_cpu_hours"]} CPU-h in total.')
"""

RUN = """\
import json, time
from pathlib import Path
from aegis.shortcut_s2.experiment import Ledger, Runner, StopRun, prepare

out = Path(OUTPUT_DIR)
out.mkdir(parents=True, exist_ok=True)
ledger = Ledger(out / 'compute_ledger.csv', approvals['stop_at_cpu_hours'])
cpu, wall = time.process_time(), time.perf_counter()
# Loads and cleans as Config A does, checks the eligible families and S1's zero counts before any fit.
prepared = prepare(config)
ledger.record(STAGE, 'load, clean and check the dataset', time.process_time() - cpu, time.perf_counter() - wall)
print(f'Data ready: {len(prepared.ds.y):,} rows after cleaning; held-out families {prepared.families}')
runner = Runner(prepared, config, out, ledger)
try:
    if STAGE == 'report':
        result = runner.report(Path(CONFIG_B_RESULTS))
    else:
        result = runner.run_stage(STAGE)
except StopRun as stop:
    print(f'STOPPED: {stop}')
    print('The stop is final for this stage: return the outputs; the owner decides what happens next.')
    raise
print(json.dumps(result, indent=1, default=str))
"""

RESULTS = """\
import pandas as pd
pd.set_option('display.max_rows', 200, 'display.width', 200, 'display.max_columns', 40)

print('Compute ledger (CPU time per step):')
ledger_rows = pd.read_csv(out / 'compute_ledger.csv')
display(ledger_rows)
print(f'Total so far: {ledger.total_hours():.2f} CPU-h (stop at {ledger.stop_at})')

if STAGE == 'calibration':
    done = json.loads((out / 'stage_calibration.done').read_text(encoding='utf-8'))
    print(f"CPU per fit: {done['cpu_seconds_per_fit'] / 60:.1f} min. Projected for main and rerun "
          f"({done['fits_projected']} fits): {done['projected_cpu_hours']:.2f} CPU-h; "
          'the registered planning estimate is about 6 and the stop is 12.')
    print('Reference recall, seed 0 (a sanity check against earlier reference runs, not an S2 result):')
    folds = runner.folds.load_all()
    display(folds[folds['target_fpr'] == TARGET_FPRS[0]][
        ['family', 'variant', 'raw_recall', 'recall', 'raw_fpr', 'auc', 'n_features', 'train_rows']].round(4))
elif STAGE == 'report':
    for name in sorted(out.glob('*.csv')):
        if name.name not in ('results.csv', 'compute_ledger.csv'):
            print(name.name)
            display(pd.read_csv(name).round(4))
    print(json.dumps(json.loads((out / 'summary.json').read_text(encoding='utf-8')), indent=1)[:5000])
else:
    print(f"Stage {STAGE} finished: {json.loads((out / f'stage_{STAGE}.done').read_text(encoding='utf-8'))}")
"""

PACKAGE = """\
import zipfile, platform, sklearn

manifest = {'stage': STAGE, 'source_version': SOURCE_VERSION, 's2_identity': identity.digest(),
            'config_a_identity': frozen_digest(), 'registration_sha256': REGISTRATION_SHA256,
            'python': platform.python_version(), 'scikit_learn': sklearn.__version__, 'cpus': cpus, 'ram_gb': ram_gb}
(out / f'manifest_{STAGE}.json').write_text(json.dumps(manifest, indent=1), encoding='utf-8')
archive = out / f'aegis_shortcut_s2_{STAGE}.zip'
with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as bundle:
    for path in sorted(out.rglob('*')):
        if path.is_file() and path.suffix in ('.csv', '.json', '.done') and path != archive:
            bundle.write(path, path.relative_to(out).as_posix())
print('Return this file with the executed notebook:', archive)
"""


def build() -> nbformat.NotebookNode:
    return new_notebook(
        cells=[
            new_markdown_cell(INTRO),
            new_markdown_cell("## 1. Settings"),
            new_code_cell(SETTINGS),
            new_markdown_cell("## 2. Setup"),
            new_code_cell(DEPENDENCIES),
            base.embedded_source_cell(),
            registration_cell(),
            new_code_cell(ENVIRONMENT),
            new_markdown_cell("## 3. Find the data"),
            new_code_cell(LOCATE),
            new_markdown_cell("## 4. Check identity and authorization\nThe notebook stops here if this stage is not "
                              "authorized for this exact code."),
            new_code_cell(GUARD),
            new_markdown_cell("## 5. Run the stage\nA line appears after each fold."),
            new_code_cell(RUN),
            new_markdown_cell("## 6. Results"),
            new_code_cell(RESULTS),
            new_markdown_cell("## 7. Package the results"),
            new_code_cell(PACKAGE),
        ],
        metadata={
            "kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
            "language_info": {"name": "python"},
        },
    )


def main() -> None:
    nbformat.write(build(), OUTPUT)
    print(f"Wrote {OUTPUT} (source version {base.source_hash()})")


if __name__ == "__main__":
    main()
