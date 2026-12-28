"""CloudGuard ML - M5 : evaluation finale sur les 55 fenetres de test.

Entrees : alertes Wazuh (M4), variables du test (M2), labels prives (evaluateur).
"""
import json
from pathlib import Path

import pandas as pd

ICI = Path(__file__).resolve().parent
ALERTES = ICI / "data" / "wazuh_test.csv"
VARIABLES = ICI / "data" / "test_features.csv"
LABELS = ICI / "private" / "test_labels_private.csv"  # jamais sur GitHub
SEUIL = 0.25  # seuil fige par M3


def calculer_metriques(labels, alertes):
    """Compte VP, FP, VN, FN puis calcule precision et rappel."""
    vp = int(((labels == 1) & (alertes == 1)).sum())
    fp = int(((labels == 0) & (alertes == 1)).sum())
    vn = int(((labels == 0) & (alertes == 0)).sum())
    fn = int(((labels == 1) & (alertes == 0)).sum())
    precision = vp / (vp + fp) if vp + fp else None  # None : aucune alerte
    rappel = vp / (vp + fn) if vp + fn else None     # None : aucun cas suspect
    return {"VP": vp, "FP": fp, "VN": vn, "FN": fn,
            "precision": precision, "rappel": rappel}


def preparer_resultats():
    """Relie les trois fichiers par sample_id, une ligne par fenetre."""
    alertes = pd.read_csv(ALERTES).drop(columns=["window_id"])
    donnees = alertes.merge(pd.read_csv(VARIABLES), on="sample_id", validate="1:1")
    donnees = donnees.merge(pd.read_csv(LABELS), on="sample_id", validate="1:1")

    # Controles : aucune fenetre perdue, decisions coherentes.
    assert len(donnees) == len(alertes) == 55, "fenetres manquantes"
    ou = donnees["baseline_alert"] | donnees["ml_alert"]
    assert (ou == donnees["enriched_alert"]).all(), "colonne OU incoherente"
    assert ((donnees["risk_score"] >= SEUIL).astype(int) == donnees["ml_alert"]).all(), \
        "alertes ML incoherentes avec le seuil"
    return donnees


if __name__ == "__main__":
    donnees = preparer_resultats()
    metriques = {
        nom: calculer_metriques(donnees["label"], donnees[colonne])
        for nom, colonne in [("regle_seule", "baseline_alert"),
                             ("regle_ou_ml", "enriched_alert")]
    }
    (ICI / "metrics_test.json").write_text(json.dumps(metriques, indent=2), encoding="utf-8")
    print(json.dumps(metriques, indent=2))
