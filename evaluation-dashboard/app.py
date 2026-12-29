"""CloudGuard ML - M5 : tableau de bord Streamlit."""
import json

import altair as alt
import pandas as pd
import streamlit as st

from evaluate import LABELS, SEUIL, calculer_metriques, preparer_resultats

# Couleurs : une par configuration, et une par type de résultat
GRIS, TURQUOISE = "#94A3B8", "#22D3EE"
VERT, ROUGE, ORANGE, VIOLET = "#34D399", "#F87171", "#FBBF24", "#A78BFA"

st.set_page_config(page_title="CloudGuard ML", page_icon="🛡️", layout="wide")

st.markdown("""
<style>
.block-container {padding-top: 1.5rem; max-width: 1250px;}
.bandeau {background: linear-gradient(110deg, #0E7490, #1E1B4B); border: 1px solid #22D3EE;
          border-radius: 16px; padding: 24px 30px; margin-bottom: 18px;}
.bandeau h1 {margin: 0; padding: 0; font-size: 2.4rem; color: #FFFFFF;}
.bandeau p {margin: 6px 0 0; color: #CFFAFE; font-size: 1.1rem;}
.etiquette {display: inline-block; margin: 12px 8px 0 0; padding: 3px 14px; border-radius: 20px;
            background: #FFFFFF22; color: #FFFFFF; font-size: .85rem;}
.stTabs [data-baseweb="tab-list"] {gap: 8px;}
.stTabs [data-baseweb="tab"] {background: #151D33; border-radius: 10px 10px 0 0; padding: 8px 20px;}
.stTabs [aria-selected="true"] {background: #164E63;}
.grille {display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px;
         margin: 8px 0 18px;}
.carte {background: #151D33; border-radius: 14px; padding: 16px 20px; border-top: 5px solid;
        margin-bottom: 6px;}
.carte span {color: #CBD5E1; font-size: .95rem;}
.carte b {display: block; font-size: 2.6rem; line-height: 1.25;}
.carte small {color: #94A3B8;}
.flux {display: flex; flex-wrap: wrap; align-items: center; gap: 10px; margin-bottom: 18px;}
.etape {flex: 1; min-width: 150px; background: #151D33; border: 1px solid #334155;
        border-radius: 12px; padding: 12px; text-align: center; color: #F1F5F9;}
.etape.moi {border: 2px solid #22D3EE; background: #164E63;}
.etape small {display: block; color: #CBD5E1;}
.fleche {color: #22D3EE; font-size: 1.5rem;}
.message {border-left: 6px solid #34D399; background: #0F2E2A; border-radius: 10px;
          padding: 16px 20px; font-size: 1.15rem; color: #F1F5F9;}
.matrice {width: 100%; border-collapse: separate; border-spacing: 8px; color: #F1F5F9;}
.matrice th {color: #CBD5E1; font-weight: 600; border: none;}
.matrice td {text-align: center; border-radius: 12px; padding: 20px; border: none;}
.matrice b {font-size: 2.6rem; display: block;}
</style>
""", unsafe_allow_html=True)

st.markdown("""
<div class="bandeau">
  <h1>🛡️ CloudGuard ML</h1>
  <p>Détecter les accès suspects au stockage cloud : que change le Machine Learning dans Wazuh ?</p>
  <span class="etiquette">AWS S3 + CloudTrail</span><span class="etiquette">Wazuh</span>
  <span class="etiquette">Gradient Boosting</span><span class="etiquette">ENSAM Casablanca · CSCC 2</span>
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


(onglet_vue, onglet_matrices, onglet_seuil, onglet_alertes,
 onglet_trace, onglet_limites) = st.tabs(
    ["📊 Vue d'ensemble", "🧮 Matrices", "🎚️ Seuil", "🔎 Alertes",
     "🧾 Traçabilité", "⚠️ Limites"])

# 1. Vue d'ensemble
def carte(titre, valeur, detail, couleur):
    return (f'<div class="carte" style="border-color:{couleur}"><span>{titre}</span>'
            f'<b style="color:{couleur}">{valeur}</b><small>{detail}</small></div>')


with onglet_vue:
    st.markdown(f"""
<div class="flux">
 <div class="etape">☁️ Accès au stockage<small>journaux CloudTrail</small></div><span class="fleche">➜</span>
 <div class="etape">🧩 Fenêtres de 5 min<small>une par identité (M2)</small></div><span class="fleche">➜</span>
 <div class="etape">🤖 Modèle ML<small>score de risque (M3)</small></div><span class="fleche">➜</span>
 <div class="etape">🚨 Wazuh<small>règles et alertes (M4)</small></div><span class="fleche">➜</span>
 <div class="etape moi">📊 Évaluation<small>ce dashboard (M5)</small></div>
</div>
<div class="grille">
 {carte("Cas suspects détectés", f"{enrichie['VP']} / {nb_suspects}", f"règle seule : {regle['VP']} / {nb_suspects}", VERT)}
 {carte("Cas suspects manqués", enrichie['FN'], f"règle seule : {regle['FN']}", ROUGE)}
 {carte("Fausses alertes", enrichie['FP'], f"règle seule : {regle['FP']}", ORANGE)}
 {carte("Précision", pourcentage(enrichie['precision']), f"règle seule : {pourcentage(regle['precision'])}", TURQUOISE)}
 {carte("Rappel", pourcentage(enrichie['rappel']), f"règle seule : {pourcentage(regle['rappel'])}", VIOLET)}
</div>
<div class="message"><b>À retenir :</b> sur {len(donnees)} fenêtres de test, la règle OU ML détecte
{enrichie['VP'] - regle['VP']} cas de plus que la règle seule. Le gain n'apparaît pas sur la validation :
il reste à confirmer.</div>
""", unsafe_allow_html=True)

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
    valeurs = base.mark_text(dy=-12, fontSize=20, fontWeight="bold", color="#F1F5F9").encode(text="Fenêtres:Q")
    st.altair_chart((barres + valeurs).properties(height=380).configure_axis(labelFontSize=15, titleFontSize=15).configure_legend(labelFontSize=15), width="stretch")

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
    st.markdown('<div class="grille">'
                + carte("Alertes", total, "fenêtres signalées", TURQUOISE)
                + carte("Détectés", m["VP"], "cas suspects trouvés", VERT)
                + carte("Manqués", m["FN"], "cas suspects ratés", ROUGE)
                + carte("Fausses alertes", m["FP"], "normales signalées", ORANGE)
                + "</div>", unsafe_allow_html=True)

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
        color="#F1F5F9", strokeDash=[6, 4]).encode(x="Seuil:Q")
    st.altair_chart((lignes_seuil + repere).properties(height=360).configure_axis(labelFontSize=14, titleFontSize=15).configure_legend(labelFontSize=15), width="stretch")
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
    colonnes_utiles = ["sample_id", "resultat", "risk_score", "baseline_alert", "ml_alert",
                       "requests", "distinct_objects", "baseline_alert_id", "ml_alert_id"]
    st.dataframe(selection[colonnes_utiles], hide_index=True, width="stretch", height=460, column_config={
        "sample_id": "Fenêtre",
        "resultat": "Résultat (règle OU ML)",
        "baseline_alert": "Règle",
        "ml_alert": "ML",
        "requests": "Requêtes",
        "distinct_objects": "Objets distincts",
        "baseline_alert_id": "Alerte Wazuh (règle)",
        "ml_alert_id": "Alerte Wazuh (ML)",
        "risk_score": st.column_config.ProgressColumn(
            "Score ML", min_value=0.0, max_value=1.0, format="%.3f"),
    })

# 5. De l'alerte au journal brut (fichier de démonstration du membre 4)
TRACE = LABELS.parent / "demo_trace.txt"


def lire_trace(chemin):
    """Le fichier contient plusieurs objets JSON à la suite : un par alerte."""
    texte, position, alertes = chemin.read_text(encoding="utf-8-sig").strip(), 0, []
    decodeur = json.JSONDecoder()
    while position < len(texte):
        objet, fin = decodeur.raw_decode(texte, position)
        alertes.append(objet)
        position = fin
        while position < len(texte) and texte[position].isspace():
            position += 1
    return alertes


with onglet_trace:
    if not TRACE.exists():
        st.info("Trace absente : copiez demo_trace.txt dans evaluation-dashboard/private")
    else:
        alertes = lire_trace(TRACE)
        fenetre = alertes[0]["window"]
        evenements = alertes[0]["raw_events"]
        st.subheader("De l'alerte au journal brut")
        st.caption("Exemple sur une fenêtre de validation : elle ne fait pas partie des "
                   f"{len(donnees)} fenêtres de test et n'entre dans aucun résultat.")

        for colonne, alerte in zip(st.columns(len(alertes)), alertes):
            type_alerte = "Alerte ML" if "CloudGuard ML" in alerte["description"] else "Alerte règle"
            colonne.markdown(carte(
                f"{type_alerte} · niveau Wazuh {alerte['level']}", alerte["rule_id"],
                f"identifiant {alerte['alert_id']}<br>{alerte['description'].split(':', 1)[1].split(', fenetre')[0] if type_alerte == 'Alerte règle' else 'score ' + alerte['description'].split('score ')[1].split(',')[0]}",
                ORANGE if type_alerte == "Alerte règle" else VIOLET), unsafe_allow_html=True)

        st.markdown(f"**Fenêtre** `{fenetre['window_id'][:12]}…` · début {fenetre['window_start']} · "
                    f"{fenetre['role_name']} · {fenetre['requests']} requêtes · "
                    f"{fenetre['distinct_objects']} objets distincts")

        relies = {e["eventID"] for e in evenements} == set(fenetre["event_ids"])
        if relies:
            st.success(f"Les {len(evenements)} événements bruts correspondent exactement "
                       "à ceux de la fenêtre.")
        else:
            st.error("Les événements bruts ne correspondent pas à la fenêtre.")
        st.dataframe(
            pd.DataFrame(evenements)[["eventTime", "eventName", "object", "eventID"]],
            hide_index=True, width="stretch",
            column_config={"eventTime": "Heure", "eventName": "Action",
                           "object": "Fichier", "eventID": "Identifiant de l'événement"})

# 6. Limites
with onglet_limites:
    st.warning(f"**Petit jeu de test** : {len(donnees)} fenêtres, dont {nb_suspects} suspectes. "
               "Un seul cas change fortement les pourcentages.")
    st.warning("**Données simulées**, graine de génération publique : évaluation exploratoire.")
    st.warning("**Validation** : règle OU ML n'y apportait aucun gain. "
               "Le gain observé sur le test ne doit pas être généralisé.")
