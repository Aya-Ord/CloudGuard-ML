"""CloudGuard ML - M5 : tableau de bord Streamlit."""
from pathlib import Path

import pandas as pd
import streamlit as st

from evaluate import SEUIL, calculer_metriques

ICI = Path(__file__).resolve().parent

st.set_page_config(page_title="CloudGuard ML", layout="wide")
st.title("CloudGuard ML - Evaluation de la detection")
st.warning("Résultats PROVISOIRES : règle et modèle d'essai, sur les données de "
           "validation. Ce ne sont pas des alertes Wazuh.")

fichier = ICI / "results.csv"
if not fichier.exists():
    st.error("results.csv absent : lancez d'abord evaluate.py")
    st.stop()
donnees = pd.read_csv(fichier)


def pourcentage(valeur):
    return "non défini" if valeur is None else f"{valeur:.1%}"


# 1. Comparaison au seuil retenu
st.header("1. Comparaison")
configurations = {
    "Règle seule": donnees["baseline_alert"],
    "Règle OU ML": donnees["baseline_alert"] | donnees["ml_alert"],
}
colonnes = st.columns(2)
tableau = {}
for colonne, (nom, alertes) in zip(colonnes, configurations.items()):
    m = calculer_metriques(donnees["label"], alertes)
    tableau[nom] = m
    with colonne:
        st.subheader(nom)
        a, b = st.columns(2)
        a.metric("Précision", pourcentage(m["precision"]))
        b.metric("Rappel", pourcentage(m["rappel"]))
        st.write("Matrice de confusion")
        st.table(pd.DataFrame(
            [[m["VN"], m["FP"]], [m["FN"], m["VP"]]],
            index=["Réel normal", "Réel suspect"],
            columns=["Pas d'alerte", "Alerte"]))

st.bar_chart(
    pd.DataFrame(tableau).loc[["VP", "FN", "FP"]]
    .rename(index={"VP": "Détectés", "FN": "Manqués", "FP": "Fausses alertes"}),
    stack=False)

# 2. Curseur de seuil (analyse exploratoire)
st.header("2. Effet du seuil (exploratoire)")
seuil = st.slider("Seuil du modèle", 0.0, 1.0, SEUIL, 0.01)
alertes_seuil = donnees["baseline_alert"] | (donnees["risk_score"] >= seuil).astype(int)
m = calculer_metriques(donnees["label"], alertes_seuil)
a, b, c, d = st.columns(4)
a.metric("Alertes", int(alertes_seuil.sum()))
b.metric("Détectés", m["VP"])
c.metric("Manqués", m["FN"])
d.metric("Fausses alertes", m["FP"])
st.caption("Ce curseur ne sert pas à choisir le seuil officiel.")

# 3. Exemples
st.header("3. Examiner les fenêtres")
filtre = st.selectbox("Afficher", [
    "Toutes", "Décisions différentes", "Cas manqués", "Fausses alertes"])
enrichie = configurations["Règle OU ML"]
masques = {
    "Toutes": donnees["label"].notna(),
    "Décisions différentes": donnees["baseline_alert"] != enrichie,
    "Cas manqués": (donnees["label"] == 1) & (enrichie == 0),
    "Fausses alertes": (donnees["label"] == 0) & (enrichie == 1),
}
selection = donnees[masques[filtre]]
st.write(f"{len(selection)} fenêtre(s)")
st.dataframe(selection, hide_index=True)
