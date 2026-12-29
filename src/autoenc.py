"""Autoencodeur tabulaire entraîné sur le trafic normal seul.

L'erreur de reconstruction sert de score d'anomalie : un trafic qui ne ressemble
pas au normal appris se reconstruit mal. Utilisé pour les attaques inconnues
(plan utilisateur) et le plan de contrôle. CPU suffit vu la taille des données.
"""
from __future__ import annotations

import numpy as np
import torch
from torch import nn


class AE(nn.Module):
    def __init__(self, d, cache=(32, 8)):
        super().__init__()
        h1, h2 = cache
        self.enc = nn.Sequential(nn.Linear(d, h1), nn.ReLU(), nn.Linear(h1, h2), nn.ReLU())
        self.dec = nn.Sequential(nn.Linear(h2, h1), nn.ReLU(), nn.Linear(h1, d))

    def forward(self, x):
        return self.dec(self.enc(x))


class Detecteur:
    """Normalise, entraîne sur le normal, puis score par erreur de reconstruction.

    log1p : les variables de flux (octets, débits) s'étalent sur plusieurs ordres de grandeur ;
    sans compression, quelques valeurs extrêmes dominent l'erreur de reconstruction.
    """

    def __init__(self, epoques=40, lot=256, lr=1e-3, cache=(32, 8), log1p=True, graine=0):
        self.graine = graine
        self.epoques, self.lot, self.lr, self.cache, self.log1p = epoques, lot, lr, cache, log1p

    def _prep(self, X):
        X = np.asarray(X, "float32")
        return np.log1p(np.clip(X, 0, None)) if self.log1p else X

    def fit(self, Xn):
        torch.manual_seed(self.graine)
        Xn = self._prep(Xn)
        self.moy, self.ec = Xn.mean(0), Xn.std(0) + 1e-6
        Z = torch.tensor((Xn - self.moy) / self.ec)
        self.net = AE(Z.shape[1], self.cache)
        opt = torch.optim.Adam(self.net.parameters(), lr=self.lr)
        perte = nn.MSELoss()
        ch = torch.utils.data.DataLoader(torch.utils.data.TensorDataset(Z), batch_size=self.lot, shuffle=True)
        self.net.train()
        for _ in range(self.epoques):
            for (xb,) in ch:
                opt.zero_grad()
                perte(self.net(xb), xb).backward()
                opt.step()
        self.net.eval()
        return self

    def score(self, X):
        Z = torch.tensor((self._prep(X) - self.moy) / self.ec)
        with torch.no_grad():
            r = self.net(Z)
        return ((r - Z) ** 2).mean(1).numpy()
