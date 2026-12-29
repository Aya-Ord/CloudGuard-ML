# CloudGuard ML - Synthese de l'evaluation (M5)

## Contexte et risque
Cinq identites IAM simulees accedent a des documents fictifs dans Amazon S3.
Risque etudie : lecture ou modification inhabituelle de documents, pouvant
preparer une exfiltration (MITRE T1530). Les journaux viennent de CloudTrail.
Le cahier des charges proposait MinIO ; l'equipe est passee a AWS S3.

## Protocole
- Unite : une identite pendant une fenetre de 5 minutes.
- Entrainement 235, validation 50, test 55 (decoupage chronologique).
- Test : 16 fenetres suspectes, 39 normales ; jointure par sample_id.
- Comptage : au plus une alerte par fenetre et par configuration.
- Regles, modele et seuil figes avant l'ouverture des labels.

## Configurations
- Regle Wazuh : distinct_objects >= 5, ou max_repeats >= 7, ou known_bytes >= 150000.
- Modele : Gradient Boosting (50 arbres, profondeur 2, taux 0,05), seuil 0,25.
- Enrichie : regle OU modele.

## Resultats sur le test (officiels)
| Mesure | Regle seule | Regle OU ML |
|---|---:|---:|
| VP | 7 | 9 |
| FP | 8 | 8 |
| VN | 31 | 31 |
| FN | 9 | 7 |
| Precision | 46,7 % | 52,9 % |
| Rappel | 43,8 % | 56,2 % |

## Analyse
- Le ML ajoute test-0014 et test-0017, deux cas suspects, sans fausse alerte en plus.
- Ces fenetres ont 4 objets distincts, juste sous le seuil de 5 de la regle.
- 7 cas suspects sont manques par les deux configurations.
- Sur la validation (50 fenetres), l'ajout du ML n'apportait aucun gain
  (VP 8, FP 11, FN 4 dans les deux cas). Le gain n'est donc pas general.
- Priorisation (idee de M4) : sur le test, les 14 fenetres signalees par les deux
  contiennent 6 cas suspects et 8 fausses alertes. L'avantage observe en
  validation ne se confirme pas.

## Tracabilite
- Chaque alerte du test a un identifiant Wazuh (colonnes baseline_alert_id, ml_alert_id).
- Exemples ajoutes par le ML : test-0014 et test-0017.

## Limites
- Petit test : un seul cas change le rappel d'environ 6 points.
- Activite simulee ; la graine de generation est publique (test exploratoire).
- Les fenetres de test ont ete transmises agregees a Wazuh : pas de trace
  jusqu'aux journaux bruts pour ces alertes.
- Wazuh a ete execute sur GitHub Actions ; lecture S3 native non testee.

## Demonstration de tracabilite (M4)
- Exemple : fenetre 93a17bca, role lab-role-04, 5 lectures (GetObject).
- Alertes Wazuh : regle 100211 (classique) et 100221 (ML, score 0,308).
- Le script trace_alert.py remonte de ces alertes aux 5 journaux.
- Exemple de demonstration, distinct des alertes test-XXXX.

## Reproduire
    python evaluation-dashboard/evaluate.py
    python -m streamlit run evaluation-dashboard/app.py
Les labels de test (prives) vont dans evaluation-dashboard/private/.
