# NetGuard DZ
Logiciel de bureau de supervision ICMP, Python / Qt / SQLite.

## Windows / VS Code
Python 3.12 ou 3.13 64 bits recommandé. Ouvrir le dossier dans VS Code.

```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```
Ajouter 127.0.0.1 (PC local) puis l'adresse de la passerelle de votre réseau autorisé (ipconfig). Tester maintenant. Surveillance toutes les 30 secondes. Les mesures et incidents persistent dans netguard.sqlite3. Export CSV et PDF dans Historique.

La durée mesurée comprend le lancement de ping : ce n'est pas le RTT ICMP exact. Une absence de réponse ne prouve pas une panne (pare-feu possible). Inventaire manuel, pas de découverte automatique, pas de capture de paquets, pas de MAC ni de topologie automatique. Aucun privilège administrateur requis normalement. Ne tester que des équipements autorisés. Interface non testée ici faute de PySide6.
 ## Documentation

Le rapport présente la conception, les fonctionnalités,
l'architecture et les résultats des tests de NetGuard DZ.

[Consulter le rapport explicatif (PDF)](docs/Rapport_NetGuard_DZ.pdf)