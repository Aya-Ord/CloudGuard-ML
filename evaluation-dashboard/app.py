"""CloudGuard ML - M5 : tableau de bord Streamlit."""
import altair as alt
import pandas as pd
import streamlit as st

from evaluate import LABELS, SEUIL, calculer_metriques, preparer_resultats

# Couleurs : une par configuration, et une par type de résultat
GRIS, TURQUOISE = "#7C8DB0", "#00C2B2"
VERT, ROUGE, ORANGE, FOND = "#22C55E", "#EF4444", "#F59E0B", "#131C2E"

st.set_page_config(page_title="CloudGuard ML", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
.block-container {padding-top: 2.5rem; max-width: 1200px;}
.bandeau {border-left: 6px solid #00C2B2; background: #131C2E; border-radius: 10px;
          padding: 18px 24px; margin-bottom: 14px; color: #E6EDF7;}
.bandeau h1 {margin: 0; padding: 0; font-size: 2rem; color: #E6EDF7;}
.bandeau p {margin: 4px 0 0; color: #9FB0CC;}
[data-testid="stMetric"] {background: #131C2E; border: 1px solid #24324D;
          border-radius: 10px; padding: 14px 18px;}
.matrice {width: 100%; border-collapse: separate; border-spacing: 6px; color: #E6EDF7;}
.matrice th {color: #9FB0CC; font-weight: 500; border: none;}
.matrice td {text-align: center; border-radius: 10px; padding: 14px; border: none;}
.matrice b {font-size: 1.8rem; display: block;}
</style>
""", unsafe_allow_html=True)

st.markdown("""
<div class="bandeau">
  <h1>🛡️ CloudGuard ML</h1>
  <p>Détection des événements de sécurité cloud : que change le Machine Learning dans Wazuh ?</p>
</div>
""", unsafe_allow_html=True)

if not LABELS.exists():
    st.error("Labels absents : copiez test_labels_private.csv dans evaluation-dashboard/private")
    st.stop()
donnees = preparer_resultats()

regle = calculer_metriques(donnees["label"], donnees["baseline_alert"])
enrichie = calculer_metriques(donnees["label"], donnees["enriched_alert"])
nb_suspects = int(donnees["label"].sum())


def pourcentage(valeur):
    return "non défini" if valeur is None else f"{valeur:.1%}"


def ecart(avant, apres):
    if avant is None or apres is None:
        return None
    return f"{(apres - avant) * 100:+.1f} points"


def matrice(m):
    def case(nombre, texte, couleur):
        return f'<td style="background:{couleur}26;border:1px solid {couleur}"><b>{nombre}</b>{texte}</td>'
    return (
        '<table class="matrice"><tr><th></th><th>Pas d\'alerte</th><th>Alerte</th></tr>'
        "<tr><th>Réel normal</th>"
        + case(m["VN"], "VN : normal, pas d'alerte", GRIS)
        + case(m["FP"], "FP : fausse alerte", ORANGE)
        + "</tr><tr><th>Réel suspect</th>"
        + case(m["FN"], "FN : cas manqué", ROUGE)
        + case(m["VP"], "VP : cas détecté", VERT)
        + "</tr></table>")


onglet_vue, onglet_matrices, onglet_seuil, onglet_alertes, onglet_limites = st.tabs(
    ["📊 Vue d'ensemble", "🧮 Matrices", "🎚️ Seuil", "🔎 Alertes", "⚠️ Limites"])

# 1. Vue d'ensemble
with onglet_vue:
    a, b, c, d = st.columns(4)
    a.metric("Fenêtres de test", len(donnees))
    b.metric("Cas réellement suspects", nb_suspects)
    c.metric("Détectés : règle OU ML", f"{enrichie['VP']} / {nb_suspects}",
             f"{enrichie['VP'] - regle['VP']:+d} vs règle seule")
    d.metric("Fausses alertes", enrichie["FP"],
             f"{enrichie['FP'] - regle['FP']:+d} vs règle seule", delta_color="off")

    a, b = st.columns(2)
    a.metric("Précision (règle OU ML)", pourcentage(enrichie["precision"]),
             ecart(regle["precision"], enrichie["precision"]))
    b.metric("Rappel (règle OU ML)", pourcentage(enrichie["rappel"]),
             ecart(regle["rappel"], enrichie["rappel"]))

    st.subheader("Règle seule comparée à règle OU ML")
    lignes = [
        {"Résultat": nom, "Configuration": config, "Fenêtres": m[cle]}
        for config, m in (("Règle seule", regle), ("Règle OU ML", enrichie))
        for cle, nom in (("VP", "Détectés"), ("FN", "Manqués"), ("FP", "Fausses alertes"))
    ]
    base = alt.Chart(pd.DataFrame(lignes)).encode(
        x=alt.X("Résultat:N", sort=None, title=None, axis=alt.Axis(labelAngle=0)),
        xOffset=alt.XOffset("Configuration:N", sort=None),
        y=alt.Y("Fenêtres:Q"))
    barres = base.mark_bar(cornerRadiusEnd=5).encode(
        color=alt.Color("Configuration:N", sort=None, title=None,
                        scale=alt.Scale(domain=["Règle seule", "Règle OU ML"],
                                        range=[GRIS, TURQUOISE]),
                        legend=alt.Legend(orient="top")))
    valeurs = base.mark_text(dy=-10, fontSize=15, color="#E6EDF7").encode(text="Fenêtres:Q")
    st.altair_chart((barres + valeurs).properties(height=340), width="stretch")

# 2. Matrices de confusion
with onglet_matrices:
    for colonne, (nom, m) in zip(st.columns(2),
                                 (("Règle seule", regle), ("Règle OU ML", enrichie))):
        with colonne:
            st.subheader(nom)
            st.markdown(matrice(m), unsafe_allow_html=True)
            st.caption(f"Précision = {m['VP']} / ({m['VP']} + {m['FP']}) = {pourcentage(m['precision'])}")
            st.caption(f"Rappel = {m['VP']} / ({m['VP']} + {m['FN']}) = {pourcentage(m['rappel'])}")

# 3. Curseur de seuil (analyse exploratoire)
with onglet_seuil:
    seuil = st.slider("Seuil du modèle", 0.0, 1.0, SEUIL, 0.01)

    def au_seuil(s):
        alertes = donnees["baseline_alert"] | (donnees["risk_score"] >= s).astype(int)
        return int(alertes.sum()), calculer_metriques(donnees["label"], alertes)

    total, m = au_seuil(seuil)
    a, b, c, d = st.columns(4)
    a.metric("Alertes", total)
    b.metric("Détectés", m["VP"])
    c.metric("Manqués", m["FN"])
    d.metric("Fausses alertes", m["FP"])

    courbes = []
    for i in range(101):
        _, r = au_seuil(i / 100)
        for cle, nom in (("VP", "Détectés"), ("FN", "Manqués"), ("FP", "Fausses alertes")):
            courbes.append({"Seuil": i / 100, "Résultat": nom, "Fenêtres": r[cle]})
    lignes_seuil = alt.Chart(pd.DataFrame(courbes)).mark_line(strokeWidth=3).encode(
        x="Seuil:Q", y="Fenêtres:Q",
        color=alt.Color("Résultat:N", title=None,
                        scale=alt.Scale(domain=["Détectés", "Manqués", "Fausses alertes"],
                                        range=[VERT, ROUGE, ORANGE]),
                        legend=alt.Legend(orient="top")))
    repere = alt.Chart(pd.DataFrame({"Seuil": [seuil]})).mark_rule(
        color="#E6EDF7", strokeDash=[6, 4]).encode(x="Seuil:Q")
    st.altair_chart((lignes_seuil + repere).properties(height=320), width="stretch")
    st.caption("Analyse exploratoire : le seuil officiel (0,25) a été figé avant le test.")

# 4. Examiner les fenêtres
with onglet_alertes:
    masques = {
        "Toutes": donnees["label"].notna(),
        "Ajoutées par le ML": (donnees["baseline_alert"] == 0) & (donnees["enriched_alert"] == 1),
        "Cas manqués": (donnees["label"] == 1) & (donnees["enriched_alert"] == 0),
        "Fausses alertes": (donnees["label"] == 0) & (donnees["enriched_alert"] == 1),
    }
    filtre = st.radio("Afficher", list(masques), horizontal=True)
    selection = donnees[masques[filtre]].copy()

    resultat = {(1, 1): "🟢 Détecté", (1, 0): "🔴 Manqué",
                (0, 1): "🟠 Fausse alerte", (0, 0): "⚪ Normal"}
    selection.insert(1, "resultat", [
        resultat[(int(l), int(a))]
        for l, a in zip(selection["label"], selection["enriched_alert"])])

    st.write(f"**{len(selection)} fenêtre(s)**")
    st.dataframe(selection, hide_index=True, width="stretch", column_config={
        "sample_id": "Fenêtre",
        "resultat": "Résultat (règle OU ML)",
        "risk_score": st.column_config.ProgressColumn(
            "Score ML", min_value=0.0, max_value=1.0, format="%.3f"),
    })

# 5. Limites
with onglet_limites:
    st.warning(f"**Petit jeu de test** : {len(donnees)} fenêtres, dont {nb_suspects} suspectes. "
               "Un seul cas change fortement les pourcentages.")
    st.warning("**Données simulées**, graine de génération publique : évaluation exploratoire.")
    st.warning("**Validation** : règle OU ML n'y apportait aucun gain. "
               "Le gain observé sur le test ne doit pas être généralisé.")
    st.info("Alertes obtenues sur Wazuh (M4), modèle figé de M3, fenêtres de 5 minutes par identité.")
