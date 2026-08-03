# Guide de tests de sécurité — J-NIDS

⚠️ **N'exécute ces tests que dans un environnement que tu contrôles**
(VM isolée, lab personnel, réseau de test). Scanner ou attaquer un réseau
sans autorisation explicite est illégal dans la quasi-totalité des pays
(en France : article 323-1 et suivants du Code pénal).

## Prérequis

```bash
sudo apt install nmap hping3 dsniff wireshark -y
```

Lance J-NIDS (voir README pour le setcap), démarre la capture sur
l'interface de test via le dashboard (`http://localhost:8080`), puis lance
les attaques depuis une AUTRE machine/VM de ton lab.

## 1. Test Port Scan (nmap)

```bash
nmap -sS -p 1-500 <IP_CIBLE>
```

- `-sS` : scan SYN "furtif" (n'établit jamais la connexion complète).
- Attendu dans J-NIDS : alerte `PORT_SCAN` de sévérité `HIGH` dès que le
  nombre de ports distincts dépasse le seuil configuré (20 par défaut) en
  moins de 10 secondes.

Comparaison Wireshark : filtre `tcp.flags.syn==1 and tcp.flags.ack==0` et
compare le nombre de paquets vus sur la fenêtre avec le compteur de J-NIDS.

## 2. Test SYN Flood (hping3)

```bash
sudo hping3 --syn --flood -p 80 <IP_CIBLE>
```

- `--flood` : envoie les paquets aussi vite que possible, sans attendre de réponse.
- Attendu : alerte `SYN_FLOOD` de sévérité `CRITICAL` une fois le seuil
  (100 SYN sans ACK par défaut) dépassé sur la fenêtre de 10s.

⚠️ Sur une VM avec peu de ressources, ce test peut réellement saturer le
service cible : reste sur des cibles de lab dédiées.

## 3. Test ARP Spoofing (arpspoof / dsniff)

```bash
sudo arpspoof -i <interface> -t <IP_VICTIME> <IP_GATEWAY>
```

- Attendu : alerte `ARP_SPOOFING` de sévérité `CRITICAL`, avec l'ancienne et
  la nouvelle MAC dans les détails, dès que J-NIDS observe le changement
  d'association IP→MAC.

Comparaison Wireshark : filtre `arp`, observe les réponses ARP non
sollicitées ("gratuitous ARP") envoyées par la machine attaquante.

## 4. Méthodologie de comparaison Wireshark vs J-NIDS

Pour chaque test :

1. Lancer une capture Wireshark en parallèle de J-NIDS sur la même interface.
2. Lancer l'attaque.
3. Comparer :
   - **Détection correcte** : J-NIDS a-t-il levé l'alerte attendue ?
   - **Délai de détection** : combien de temps entre le début de l'attaque
     (visible dans Wireshark) et l'alerte J-NIDS ?
   - **Faux positifs** : sur du trafic normal (navigation web, streaming),
     J-NIDS ne doit lever aucune alerte pendant 5-10 minutes d'usage normal.
   - **Performance** : observer l'usage CPU/mémoire de J-NIDS
     (`top`/`htop`) pendant un test à fort débit.

## 5. Grille de résultats à documenter (exemple pour ton README/rapport)

| Test | Détecté ? | Délai | Sévérité | Faux positifs observés |
|---|---|---|---|---|
| nmap -sS | ✅/❌ | ~Xs | HIGH | 0/1/... |
| hping3 --syn --flood | ✅/❌ | ~Xs | CRITICAL | 0/1/... |
| arpspoof | ✅/❌ | ~Xs | CRITICAL | 0/1/... |

Documenter ces résultats réels (avec captures d'écran du dashboard) rendra
ton README GitHub bien plus crédible pour un recruteur.
