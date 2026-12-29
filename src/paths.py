"""Localise les données brutes et les sorties, dans le worktree comme dans la copie principale.

Les données brutes (volumineuses, ignorées par Git) sont lues là où elles existent ;
les sorties (processed, results, figures) sont écrites à côté du code, donc versionnées.
"""
import os
import pathlib

_ici = pathlib.Path(__file__).resolve()
CODE = _ici.parent.parent  # racine du dépôt (contient src/)


def _dossier_data():
    if env := os.environ.get("IDS5G_DATA"):
        return pathlib.Path(env)
    for p in [CODE, *CODE.parents]:
        if (p / "data" / "raw").is_dir():
            return p / "data" / "raw"
    return CODE / "data" / "raw"


RAW = _dossier_data()
PROC = CODE / "data" / "processed"
RESULTATS = CODE / "results"
FIGURES = CODE / "figures"
for _d in (PROC, RESULTATS, FIGURES):
    _d.mkdir(parents=True, exist_ok=True)
