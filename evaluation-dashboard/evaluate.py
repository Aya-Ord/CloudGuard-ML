"""CloudGuard ML - M5 : evaluation des deux configurations.

Les resultats produits ici sont PROVISOIRES : la regle et le modele remplacent
temporairement ceux de M4 (Wazuh) et de M3 (machine learning).
"""
import json
from pathlib import Path

import pandas as pd
from sklearn.ensemble import RandomForestClassifier

ICI = Path(__file__).resolve().parent
DONNEES = ICI.parent / "dataset" / "aws-pilot-v1"
VARIABLES = ["requests", "distinct_objects", "max_repeats", "reads",
             "writes", "known_bytes", "missing_bytes"]
SEUIL = 0.50  # seuil provisoire : le seuil officiel sera donne par M3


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
    """Fabrique le tableau : une ligne par fenetre."""
    train = pd.read_csv(DONNEES / "train.csv")
    val = pd.read_csv(DONNEES / "validation.csv")

    # Une valeur manquante est remplacee par la mediane de l'entrainement.
    medianes = train[VARIABLES].median()
    x_train = train[VARIABLES].fillna(medianes)
    x_val = val[VARIABLES].fillna(medianes)

    # Regle provisoire : limites fixees sur les fenetres NORMALES d'entrainement.
    normales = train[train["label"] == 0]
    limite_objets = normales["distinct_objects"].quantile(0.95)
    limite_repetitions = normales["max_repeats"].quantile(0.95)
    regle = ((val["distinct_objects"] > limite_objets) |
             (val["max_repeats"] > limite_repetitions)).astype(int)

    # Modele provisoire : il apprend sur l'entrainement uniquement.
    modele = RandomForestClassifier(n_estimators=200, min_samples_leaf=3,
                                    random_state=42)
    modele.fit(x_train, train["label"])
    scores = modele.predict_proba(x_val)[:, 1]

    resultats = val[VARIABLES].copy()
    # validation.csv n'a pas de window_id : identifiant de remplacement.
    resultats.insert(0, "window_id", [f"val-{i:04d}" for i in range(1, len(val) + 1)])
    resultats["label"] = val["label"]
    resultats["baseline_alert"] = regle
    resultats["ml_alert"] = (scores >= SEUIL).astype(int)
    resultats["risk_score"] = scores.round(4)

    print(f"Regle : distinct_objects > {limite_objets:g} "
          f"ou max_repeats > {limite_repetitions:g}")
    return resultats


if __name__ == "__main__":
    resultats = preparer_resultats()
    assert not resultats["window_id"].duplicated().any(), "window_id en double"

    enrichie = resultats["baseline_alert"] | resultats["ml_alert"]  # le "OU"
    metriques = {
        "statut": "PROVISOIRE (validation, sans Wazuh)",
        "seuil": SEUIL,
        "regle_seule": calculer_metriques(resultats["label"], resultats["baseline_alert"]),
        "regle_ou_ml": calculer_metriques(resultats["label"], enrichie),
    }
    resultats.to_csv(ICI / "results.csv", index=False)
    (ICI / "metrics.json").write_text(json.dumps(metriques, indent=2), encoding="utf-8")
    print(json.dumps(metriques, indent=2))
