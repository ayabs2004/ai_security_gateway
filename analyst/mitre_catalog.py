"""
Catalogue de techniques MITRE ATT&CK — sous-ensemble curé et réel
(id, nom officiel, description) du référentiel public MITRE ATT&CK
Enterprise (https://attack.mitre.org/).

Limitation honnête et assumée : le référentiel complet contient plus de
200 techniques. Pour rester gérable dans ce projet, on en garde ~20,
parmi les plus fréquemment rencontrées en PME. L'architecture (mitre_rag.py)
est cependant conçue pour scaler directement à un catalogue plus complet
sans changer de logique — il suffirait d'ajouter des entrées ici.
"""

MITRE_CATALOG = [
    {
        "id": "T1110", "name": "Brute Force",
        "description": "Un attaquant tente de deviner un mot de passe en essayant de nombreuses "
                        "combinaisons successives, souvent de façon automatisée, jusqu'à trouver "
                        "la bonne combinaison ou épuiser les tentatives possibles.",
    },
    {
        "id": "T1078", "name": "Valid Accounts",
        "description": "Un attaquant utilise des identifiants de compte légitimes, volés ou "
                        "compromis, pour accéder à un système en se faisant passer pour un "
                        "utilisateur autorisé. Signe typique : une connexion réussie depuis une "
                        "adresse IP inconnue ou inhabituelle, ou à un horaire anormal pour ce compte.",
    },
    {
        "id": "T1567", "name": "Exfiltration Over Web Service",
        "description": "Des données sensibles sont extraites d'un système et envoyées vers un "
                        "service web externe (messagerie personnelle, stockage cloud public) plutôt "
                        "que vers une destination interne autorisée.",
    },
    {
        "id": "T1566", "name": "Phishing",
        "description": "Un attaquant envoie un message trompeur (email, message) pour inciter la "
                        "victime à révéler des identifiants, cliquer sur un lien malveillant ou "
                        "ouvrir une pièce jointe infectée.",
    },
    {
        "id": "T1003", "name": "OS Credential Dumping",
        "description": "Un attaquant extrait des identifiants (mots de passe, hachages) stockés "
                        "dans la mémoire ou les fichiers système d'un ordinateur compromis.",
    },
    {
        "id": "T1098", "name": "Account Manipulation",
        "description": "Un attaquant modifie les permissions, groupes ou propriétés d'un compte "
                        "existant, par exemple pour s'octroyer des droits d'administrateur ou "
                        "maintenir un accès persistant.",
    },
    {
        "id": "T1136", "name": "Create Account",
        "description": "Un attaquant crée un nouveau compte utilisateur ou administrateur pour "
                        "maintenir un accès au système, souvent avec un nom discret qui passe "
                        "inaperçu dans les audits.",
    },
    {
        "id": "T1531", "name": "Account Access Removal",
        "description": "Un attaquant supprime ou verrouille l'accès de comptes légitimes, "
                        "par exemple en changeant leur mot de passe ou en les désactivant, "
                        "pour perturber les opérations ou couvrir ses traces.",
    },
    {
        "id": "T1070", "name": "Indicator Removal",
        "description": "Un attaquant supprime ou modifie des journaux, fichiers ou autres traces "
                        "de son activité pour éviter d'être détecté ou pour ralentir une investigation.",
    },
    {
        "id": "T1562", "name": "Impair Defenses",
        "description": "Un attaquant désactive ou modifie des mécanismes de sécurité (antivirus, "
                        "pare-feu, journalisation) pour opérer sans être détecté.",
    },
    {
        "id": "T1530", "name": "Data from Cloud Storage Object",
        "description": "Un attaquant accède à des données stockées dans un service de stockage "
                        "cloud (buckets, drives partagés) pour les consulter ou les exfiltrer.",
    },
    {
        "id": "T1213", "name": "Data from Information Repositories",
        "description": "Un attaquant consulte massivement une base de données ou un système "
                        "d'information interne (CRM, ERP, wiki d'entreprise) pour en extraire "
                        "des informations sensibles.",
    },
    {
        "id": "T1552", "name": "Unsecured Credentials",
        "description": "Un attaquant trouve des identifiants stockés en clair dans des fichiers, "
                        "scripts, historiques de commandes ou variables d'environnement mal protégées.",
    },
    {
        "id": "T1204", "name": "User Execution",
        "description": "Une action malveillante est déclenchée parce qu'un utilisateur a lui-même "
                        "exécuté un fichier, cliqué sur un lien ou ouvert une pièce jointe.",
    },
    {
        "id": "T1190", "name": "Exploit Public-Facing Application",
        "description": "Un attaquant exploite une vulnérabilité dans une application exposée sur "
                        "internet (site web, API) pour obtenir un accès non autorisé au système.",
    },
    {
        "id": "T1090", "name": "Proxy",
        "description": "Un attaquant fait transiter son trafic par un serveur intermédiaire pour "
                        "masquer l'origine réelle de ses connexions et échapper à la détection basée "
                        "sur l'adresse IP.",
    },
    {
        "id": "T1105", "name": "Ingress Tool Transfer",
        "description": "Un attaquant télécharge des outils ou fichiers supplémentaires depuis "
                        "l'extérieur vers un système déjà compromis, pour poursuivre son intrusion.",
    },
    {
        "id": "T1041", "name": "Exfiltration Over C2 Channel",
        "description": "Des données volées sont renvoyées à l'attaquant en utilisant le même canal "
                        "de communication que celui utilisé pour contrôler le système compromis.",
    },
    {
        "id": "T1486", "name": "Data Encrypted for Impact",
        "description": "Un attaquant chiffre les données d'un système pour les rendre inaccessibles, "
                        "typiquement dans le cadre d'une attaque par rançongiciel (ransomware).",
    },
    {
        "id": "T1053", "name": "Scheduled Task/Job",
        "description": "Un attaquant programme l'exécution automatique et différée d'une action "
                        "malveillante, pour maintenir un accès persistant ou agir à un moment précis.",
    },
]
