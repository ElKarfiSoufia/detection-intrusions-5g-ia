"""Localise les données et les résultats, que le code tourne dans le worktree ou dans la copie principale."""
import os
import pathlib

_ici = pathlib.Path(__file__).resolve()


def _racine():
    if env := os.environ.get("IDS5G_RACINE"):
        return pathlib.Path(env)
    # On remonte jusqu'au dossier qui contient data/raw ; sinon la copie principale (hors .copie/worktrees).
    for p in [_ici.parent.parent, *_ici.parents]:
        if (p / "data" / "raw").is_dir():
            return p
    for p in _ici.parents:
        if p.name == ".copie" and p.parent.name != "worktrees":
            return p.parent
    return _ici.parent.parent


RACINE = _racine()
RAW = RACINE / "data" / "raw"
PROC = RACINE / "data" / "processed"
RESULTATS = RACINE / "results"
FIGURES = RACINE / "figures"
for _d in (PROC, RESULTATS, FIGURES):
    _d.mkdir(parents=True, exist_ok=True)
