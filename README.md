# Audit Windows et Active Directory

`Windows` `Active Directory` `Kerberos` `AD CS` `Kali Linux`

Projet personnel, début 2026, sur un domaine volontairement vulnérable. Cette page résume le rapport ; le rapport complet est disponible sur demande.

## Contexte

Dans une entreprise, **Active Directory** décide qui a accès à quoi. S'il est mal réglé, un simple compte d'employé peut suffire à tout contrôler.

J'ai pris la place d'un attaquant qui possède un compte ordinaire : **dix failles étudiées, dont une qui donne le contrôle total du domaine.** Pour chacune, la même démarche : comprendre, prouver, corriger, puis rejouer l'attaque quand c'était possible. Aucune ne vient d'un bug rare ; presque toutes viennent de droits trop larges ou de mots de passe mal rangés.

## Architecture

```mermaid
flowchart LR
    K[Kali<br/>analyse et attaque] --> P[Poste client<br/>compte sans privilège]
    K --> D[Contrôleur de domaine<br/>AD DS et AD CS]
    P -->|authentification| D
```

Deux comptes servent de repère : un compte **standard** pour attaquer, un compte **administrateur** réservé aux corrections.

## Démarche : les dix failles

| Code | Faille | En clair | Difficulté | État de la preuve |
|---|---|---|---|---|
| A1 | Droits NTFS trop larges | N'importe qui peut modifier un programme | Facile | Attaque, correction, nouvel essai refusé |
| A2 | Flux de données caché | Un programme se cache dans un fichier texte | Facile | Attaque, correction, vérification |
| B3 | Empreintes de mots de passe locales | Un administrateur peut copier les secrets du poste | Intermédiaire | Attaque prouvée, prévention seulement |
| C3 | Partage réseau ouvert à tous | Des identifiants lisibles par tout le réseau | Facile | Attaque, correction, nouvel essai refusé |
| C4 | LLMNR et NetBIOS actifs | Un intrus répond à la place du bon serveur | Intermédiaire | Attaque, correction de NetBIOS vérifiée |
| D2 | Programme de service modifiable | Remplacer le programme d'un service très privilégié | Intermédiaire | Remplacement prouvé puis bloqué |
| E2 | Mot de passe dans une description | Un secret noté dans une fiche visible de tous | Facile | Lecture, correction, vérification |
| E3 | AS-REP Roasting | Un compte livre de quoi deviner son mot de passe | Intermédiaire | Attaque, correction, nouvel essai refusé |
| E4 | Kerberoasting | Pareil, avec les comptes de service | Intermédiaire | Tickets obtenus, cassage lancé |
| **E7** | **Certificats AD CS (ESC1)** | **Obtenir un certificat au nom de l'administrateur** | **Difficile** | **Contrôle du domaine prouvé** |

## Les corrections appliquées

Pour chaque faille, le rapport montre la remédiation. Les gestes clés :

- **A1 et D2** : couper l'héritage des droits et retirer le groupe trop large, pour ne laisser que lecture et exécution aux utilisateurs (`icacls /inheritance:d`, `icacls /remove:g *S-1-5-11`).
- **A2** : repérer puis supprimer le flux caché (`Get-Item -Stream *`, `Remove-Item -Stream`).
- **C3** : fermer le partage aux deux niveaux, SMB et NTFS, en retirant « Tout le monde ».
- **C4** : désactiver NetBIOS (`SetTcpipNetbios(2)`) et LLMNR par stratégie de groupe.
- **E2 et E3** : vider la description, réinitialiser le mot de passe compromis, réactiver la pré-authentification Kerberos.
- **B3, E4, E7** : réduire le risque, avec LAPS et Credential Guard pour B3, comptes de service gérés (gMSA) pour E4, interdire au demandeur de choisir le nom du certificat pour E7.

## Reproduire ce lab

Il s'agit d'un **domaine volontairement vulnérable**, monté pour l'exercice. L'idée : créer les failles soi-même, les exploiter, puis les corriger.

**Prérequis**
- Un **Windows Server** (2019/2022) promu contrôleur de domaine (**AD DS**), avec le rôle **AD CS** (autorité de certification) pour le vecteur ESC1.
- Un **poste client Windows** joint au domaine, et un compte **standard** (sans privilège) pour jouer l'attaquant.
- Une **VM Kali Linux** sur le même réseau, avec `impacket`, `certipy`, `responder`, `BloodHound` et `netexec`.

**Créer les failles (exemples).** Chaque vecteur se met en place côté Windows :
- **A1 / D2** : donner au groupe « Utilisateurs authentifiés » le droit de modifier un programme ou le binaire d'un service (`icacls <chemin> /grant *S-1-5-11:M`).
- **A2** : cacher un exécutable dans un flux de données alternatif (dans `cmd` : `type programme.exe > fichier.txt:cache.exe`).
- **C3** : partager un dossier contenant un fichier d'identifiants, ouvert à « Tout le monde ».
- **E2** : écrire un mot de passe dans le champ *description* d'un compte AD.
- **E3 / E4** : activer « *Ne pas demander la pré-authentification Kerberos* » sur un compte (AS-REP), et déclarer un SPN sur un compte de service à mot de passe faible (Kerberoasting).
- **E7 (ESC1)** : publier un modèle de certificat autorisant le demandeur à choisir le nom (SAN).

**Exploiter depuis Kali (exemples) :**

```bash
# E3 : AS-REP Roasting
impacket-GetNPUsers domaine.local/ -usersfile users.txt -no-pass -dc-ip <IP-DC>
# E4 : Kerberoasting
impacket-GetUserSPNs domaine.local/<user>:<pass> -dc-ip <IP-DC> -request
# E7 : AD CS ESC1 : certificat au nom de l'administrateur
certipy req -u <user>@domaine.local -p <pass> -ca <CA> -template <modèle> -upn administrator@domaine.local
# Cartographier les chemins d'attaque
bloodhound-python -u <user> -p <pass> -d domaine.local -c All -ns <IP-DC>
```

Les commandes de **correction** de chaque vecteur sont dans la section précédente. Après chaque correction, rejouez l'attaque pour vérifier qu'elle échoue.

> Les commandes ci-dessus sont des **exemples** pour remonter le lab : adaptez noms de domaine, comptes et adresses. Dans le projet d'origine, les attaques A1, C3, D2 et E3 ont été rejouées après correction et refusées ; les autres sont prouvées avec les limites indiquées plus bas.

## Aperçu du rapport

![Tentative d'écriture refusée après correction des droits NTFS](images/correction-acces-refuse.png)
*Vecteur A1 corrigé : la même commande, rejouée par un compte standard, est maintenant refusée.*

![L'export des secrets locaux échoue sans privilège](images/privilege-requis.png)
*Vecteur B3 : depuis un compte standard, la copie de la base SAM est bloquée.*

![Tableau récapitulatif des dix vecteurs d'attaque, par catégorie et difficulté](images/vecteurs-attaque.png)
*Les dix vecteurs retenus, couvrant les cinq catégories (contrôle d'accès, secrets locaux, réseau, élévation, Active Directory).*

![Suppression du flux de données caché (A2)](images/ads-suppression.png)
*Vecteur A2 : le flux alternatif est supprimé proprement ; il ne reste plus que le flux principal `:$DATA` du fichier.*

![Correction du partage réseau aux deux niveaux (C3)](images/smb-remediation.png)
*Vecteur C3 corrigé : « Tout le monde » est retiré du partage et des droits NTFS, l'accès est réservé aux administrateurs.*

![Partage réseau : accès refusé après correction (C3)](images/smb-acces-refuse.png)
*Vecteur C3 : depuis le compte standard, la lecture du fichier d'identifiants est désormais refusée.*

![Programme de service : remplacement refusé après correction (D2)](images/service-acces-refuse.png)
*Vecteur D2 : après durcissement de l'ACL, le compte standard ne peut plus remplacer le binaire du service ; il n'a plus qu'un droit de lecture et d'exécution.*

## Résultat

Les vecteurs A1, C3 et E3 ont été démontrés de bout en bout : exploitation réussie, correction, puis échec de l'attaque rejouée. Pour A2, la suppression du flux caché a été vérifiée. Pour B3 et D2, l'exploitation et le durcissement sont prouvés, avec une limite assumée. Côté domaine, E2 expose un secret visible de tous, et E7 mène, depuis un simple compte, au contrôle complet du domaine.

## Limites connues

- **D2** : le remplacement du programme est prouvé, pas son exécution avec les droits SYSTEM.
- **E4** : le cassage a été lancé, sans mot de passe retrouvé dans les preuves.
- **E7** : la correction est décrite, elle n'a pas été rejouée.
- Deux autres pistes, une clé de démarrage automatique et les mots de passe dans SYSVOL, n'étaient pas vulnérables. Je les ai écartées au lieu de forcer une démonstration.

## Trois réflexes à retenir

1. **Donner le minimum de droits.** Cela ferme A1, C3 et D2.
2. **Ne jamais écrire un mot de passe en clair.** Ni dans un fichier, ni dans une description.
3. **Surveiller.** Beaucoup de ces attaques laissent une trace dans les journaux. C'est le sujet du lab SIEM Wazuh (dépôt séparé).
