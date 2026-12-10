

import json
import urllib.request

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL = "llama3.2:1b"


def analyser_ticket(ticket):
    ticket = {
        cle: valeur
        for cle, valeur in ticket.items()
        if cle not in [
            "analyse_ia",
            "modele_ia",
            "statut_ia"
        ]
    }
    prompt = f"""
Tu es un analyste en cybersecurite.

DONNEES TECHNIQUES :
{json.dumps(ticket, ensure_ascii=False)}

REGLES STRICTES :

- affected=false : la machine n'est pas concernee
  par cette CVE.
- affected=true : la machine est concernee.
- expose=true : le service est accessible.
- expose=false : exposition non confirmee.
- exploitable=true : exploitation confirmee.
- exploitable=false : exploitation non confirmee.
- exploitable=null : exploitation non verifiee.
- Un service expose n'est pas forcement vulnerable.
- EPSS est une probabilite, pas une preuve.
- KEV ne prouve pas une exploitation locale.
- CVE-2021-41773 concerne Apache HTTP Server,
  pas PostgreSQL.
- Apache 2.4.51 est corrige pour cette CVE.
- Ne modifie jamais la conclusion ni le score.
- N'invente aucune preuve.
- Ne repete pas les consignes.

Reponds en francais avec exactement trois lignes :

Constat : ...
Justification : ...
Action recommandee : ...
"""

    data = {
        "model": MODEL,
        "prompt": prompt,
        "stream": False,
        "options": {
            "temperature": 0,
            "num_predict": 350
        }
    }

    requete = urllib.request.Request(
        OLLAMA_URL,
        data=json.dumps(data).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST"
    )

    with urllib.request.urlopen(
        requete, timeout=300
    ) as response:
        resultat = json.loads(response.read())

    analyse = resultat.get("response", "").strip()

    if not resultat.get("done") or not analyse:
        raise RuntimeError("Reponse Ollama incomplete")

    if resultat.get("done_reason") == "length":
        raise RuntimeError("Analyse IA tronquee")

    print(f"[IA OK] Analyse Ollama : {ticket['asset']}")

    return analyse
