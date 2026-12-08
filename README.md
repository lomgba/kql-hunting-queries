# Détection personnalisée — Identité à risque non alertée + LOLBins + réseau suspect

Règle de détection personnalisée **Microsoft Defender XDR** (avec données Microsoft Sentinel) issue d'une démarche de *threat hunting* « Assume Breach ».
Elle fait ressortir les comptes qui **cumulent plusieurs signaux faibles** sans être déjà couverts par une alerte native.

| Paramètre | Valeur |
|---|---|
| **Fichier** | [`detection-identite-lolbin-reseau.kql`](./detection-identite-lolbin-reseau.kql) |
| **Plateforme** | Microsoft Defender XDR — Advanced Hunting / Custom detection rules (portail unifié avec Sentinel) |
| **Gravité** | Moyenne |
| **Catégorie** | Defense evasion |
| **Fréquence** | Toutes les 24 heures |
| **Retour en arrière** | 30 jours (minimum 7 jours) |

## 1. Hypothèse de chasse

> Un attaquant qui a pris le contrôle d'un compte (vol de jeton, AiTM, mot de passe compromis) va générer une **anomalie d'identité**, puis utiliser des **binaires Windows légitimes (LOLBins)** pour exécuter du code ou télécharger des outils, et enfin **communiquer vers l'extérieur**.
> Pris isolément, chacun de ces signaux est banal. **Leur cumul sur un même compte, sans alerte existante**, révèle une compromission qui passe sous le radar.

**Résumé non technique :** la requête agit comme un détective qui recoupe de petits indices. Elle écarte d'abord les comptes et ordinateurs déjà signalés, repère les utilisateurs au comportement inhabituel, vérifie s'ils ont lancé des outils Windows souvent détournés par les pirates ou contacté des adresses suspectes, puis attribue un score pour classer les cas du plus inquiétant au moins inquiétant.

## 2. Fonctionnement de la requête

```text
 ┌──────────────────────┐     ┌──────────────────────┐
 │ 2. UEBA (priorité≥5) │     │ 3. Entra risqué ≥50  │
 └──────────┬───────────┘     └──────────┬───────────┘
            └──────────────┬─────────────┘
                           ▼
          ┌─────────────────────────────────┐
          │ 4. Identités suspectes          │◄── 1. Exclusion comptes déjà alertés
          └───────────────┬─────────────────┘
                          │ (liste d'UPN)
          ┌───────────────┴─────────────────┐
          ▼                                 ▼
 ┌──────────────────────┐        ┌──────────────────────────┐
 │ 5. LOLBins/PowerShell│        │ 7. Réseau sortant public │◄── 6. Threat Intel
 └──────────┬───────────┘        └────────────┬─────────────┘
            │   ◄── 1. Exclusion postes déjà alertés ──►    │
            └──────────────┬───────────────────────────────┘
                           ▼
              ┌──────────────────────────┐
              │ 8. Corrélation + score   │
              └──────────────────────────┘
```

| Bloc | Rôle |
|---|---|
| **1** | Construit la liste des comptes (`AlertedAccounts`) et postes (`AlertedDevices`) présents dans une alerte des 7 derniers jours (`AlertEvidence`). |
| **2** | Signaux UEBA de priorité ≥ 5, normalisés sur 0–100. |
| **3** | Connexions Entra **réussies** avec un risque ≥ 50 (moyen ou élevé). |
| **4** | Fusionne 2 et 3, retire les comptes déjà alertés, agrège par `AccountUpn`. `materialize()` évite de recalculer ce bloc. |
| **5** | Exécutions de LOLBins ou de PowerShell offensif par ces comptes, hors postes déjà alertés. Conserve le `ReportId` réel de l'événement le plus récent. |
| **6** | Indicateurs TI actifs (IP, domaines, hôtes extraits des URL), dernière version de chaque indicateur. |
| **7** | Connexions sortantes publiques réussies de ces comptes qui correspondent à la TI **ou** sont initiées par un LOLBin. |
| **8** | Jointure, calcul du score, filtre « au moins deux signaux corrélés », ajout des colonnes requises par la détection (`Timestamp`, `ReportId`, `DeviceId`). |

## 3. Scoring

| Composante | Points |
|---|---|
| `IdentityScore` (max des signaux UEBA ×10 ou risque Entra) | 50 – 100 |
| Au moins une exécution de LOLBin / PowerShell offensif | +30 |
| Au moins une correspondance Threat Intel | +40 |
| Au moins une connexion Internet initiée par un LOLBin | +20 |
| Par source d'identité distincte (UEBA, Entra) | +10 |

Une ligne n'est conservée que si : `LolbinCount > 0` **ou** `TiHits > 0` **ou** `LolbinNetConns > 0` **ou** les deux sources d'identité sont présentes.

---



