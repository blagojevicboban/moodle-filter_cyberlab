# CyberLab TODO: predlozi i izmene

Ovde idu svi predlozi i planirane izmene za CyberLab (`filter_cyberlab`, `tiny_cyberlab`, `qtype_cyberlab`). Urađena
stavka se briše odavde i upisuje u CHANGELOG. Kod, README i CHANGELOG na engleskom; novi stringovi (naslovi, zadaci,
nagoveštaji preseta) idu u `en`, `sr_lt` i `sr_cr`.

Izvor (2026-12-04): nastavni plan i program za profil elektrotehničar informacionih tehnologija (`tit_sp_12_2024.pdf`):
**Zaštita informacionih sistema, IV razred** (31 T + 62 V/UKR, šest tema) i iz **Veb programiranja, III razred**
„prevencija XSS i CSRF napada“.

Stanje: `filter_cyberlab` 0.3.0 (11 modula, 27 preseta), `tiny_cyberlab` 0.2.0, `qtype_cyberlab` 0.2.0, sva tri čista.

Princip ostaje: sve radi u pregledaču nad simuliranim objektima, ništa ne dira pravu mrežu ni server, očekivana
vrednost (flag) se izvodi na serveru. Plan veliki deo vežbi radi u Kali Linux-u i Windows VM-ovima (responder, John the
Ripper, nmap, aircrack, sqlmap, metasploit); CyberLab ih ne zamenjuje, nego daje **bezbednu pripremu i proveru
razumevanja** (isti postupak nad simuliranim podacima, sa ličnim vrednostima po učeniku) i pokriva škole bez
laboratorije sa VM-ovima. Svaki preset u opisu ima napomenu o etici (plan: napad samo uz dozvolu napadane strane).

Stavke označene **[dizajn]** traže odobrenje maintainera pre koda.

---

## 1. Pokrivenost po temama

| Tema (T + V) | Pokrivenost | Šta ima | Šta fali |
|---|---|---|---|
| 1. Uvod u informacionu bezbednost (3 + 6) | ~20 % | – | faze napada (kill chain, MITRE ATT&CK) kao vežba mapiranja, prijava incidenta (CERT), vrste napadača |
| 2. Osnovi kriptologije (9 + 18) | ~55 % | Cezar (svih 25 pomaka), Vižner, frekvencijska analiza, SHA-256 lavina, HMAC, Diffie-Hellman, RSA sa malim brojevima, potpis | **steganografija**, **Plejfer**, **Hil**, **transpozicione šifre** (kolone, dvostruka), **one-time pad**, **kriptoanaliza Vižnera** (Kasiski, indeks koincidencije), **AES** (runde, režimi ECB/CBC, padding), **sekvencijalne šifre** (XOR, ponovljen ključ, RC4 igračka), **MITM na Diffie-Hellman**, MD5 vs SHA, provera heša preuzetog fajla, **modularna aritmetika i prosti brojevi**, **eliptičke krive** (mala kriva), Base64 kao vežba |
| 3. Infrastruktura javnih ključeva (4 + 8) | ~15 % | sertifikat lažnog Wi-Fi-ja | **pregled X.509 sertifikata** (polja, lanac, CA, CRL, namena, formati PEM/DER/PFX), **GnuPG simulacija** (ključevi, potpis, razmena u paru), OpenSSL komande, Let's Encrypt (ACME) tok |
| 4. Kontrola pristupa (3 + 6) | ~45 % | entropija lozinke, so i rainbow tabela, TOTP | **napad rečnikom i grubom silom** na listu heševa (kao John), **NTLM heš iz SAM / responder log** (simulirano), **matrica kontrole pristupa, ACL i lista prava**, princip minimalnih privilegija |
| 5. Sigurnost računarskih mreža (5 + 10) | ~25 % | dnevnik skeniranja portova, DNS, auth.log | **pravila mrežne barijere** (firewall builder sa paketima za test), DMZ, **proksi**, **ARP spoofing / MITM** (tabela ARP pre i posle), lažiranje MAC/IP, **WEP slabost** (ponovljen IV), WPA2 handshake, TLS rukovanje |
| 6. Sigurnost OS-a i aplikacija (7 + 14) | ~60 % | SQL injection (login, UNION), XSS (reflected, stored), JWT, IDOR, kolačići, sigurnosna zaglavlja, phishing, SPF/DKIM/DMARC | **CSRF**, ojačavanje veb servera (listanje direktorijuma, server tokens, status stranica), zlonamerni softver (vrste, indikatori), rezervne kopije i šifrovanje podataka, eskalacija privilegija, OAuth tok |

---

## 2. Faze

Procena: **S** do 2 dana, **M** 3–5 dana, **L** više od nedelju dana.

### C1: Klasična kriptografija do kraja (`0.4.0`, M)

Plan za vežbe izričito traži Cezar, Plejfer, transpozicije i Vižnerovu kriptoanalizu, „učenici rade u paru: jedan
šifruje sa svojim ključem, drugi dešifruje“.

- **`crypto_classic` alati**: `playfair` (tabela 5×5 iz ključa, parovi slova, pravila reda/kolone/pravougaonika
  prikazana korak po korak), `hill` (matrica 2×2 mod 26, provera invertibilnosti), `columnar` (transpozicija kolona,
  redosled iz ključa) i `double_columnar`, `otp` (XOR ili mod 26, upozorenje kad se ključ ponovi), `atbash` i `affine`
  kao kratke dodatne.
- **Kriptoanaliza Vižnera**: Kasiski (ponavljanja i razmaci, NZD), indeks koincidencije po dužini ključa, zatim
  frekvencijska analiza po koloni; učenik bira dužinu i slova ključa, alat pokazuje rezultat. Engleski i srpski
  (latinica bez dijakritika, i tabela frekvencija za srpski).
- **Režim „par“**: učenik A dobija lični ključ i poruku, šifrat prosleđuje učeniku B (kod iz poruke), B dešifruje;
  qtype korak `flag` prihvata poruku. **[dizajn]**: da li je potreban server-side par (dva učenika u istom pokušaju) ili
  je dovoljan „lažni par“ koji generiše server.
- **Preseti**: `playfair`, `hill`, `columnar`, `double-columnar`, `otp-reuse`, `vigenere-break`, `affine-brute`.

### C2: Moderna kriptografija (`0.5.0`, L)

- **AES vizuelno**: jedna runda korak po korak (SubBytes, ShiftRows, MixColumns, AddRoundKey) nad 4×4 stanjem;
  šifrovanje teksta sa izborom ključa 128/192/256, **režimi ECB i CBC** sa slikom (ECB „pingvin“: blokovi se vide),
  **PKCS#7 padding**, veličina šifrata i vreme. WebCrypto za stvarno šifrovanje, sopstvena implementacija samo za
  prikaz runde (testirana prema NIST vektorima).
- **Sekvencijalne šifre**: XOR sa keystream-om, napad na **ponovljen ključ** (dva šifrata XOR-ovana daju XOR otvorenih
  tekstova), RC4 igračka (KSA/PRGA prikaz), pomen A5/1.
- **Modularna aritmetika i prosti brojevi**: kalkulator `a^b mod n`, Euklid i prošireni Euklid (inverz), test
  prostosti, Ulamova spirala; uz RSA preset kao priprema (plan ima posebnu vežbu).
- **MITM na Diffie-Hellman**: tri strane (Alisa, Bob, Mallory), Mallory menja javne vrednosti, dve deljene tajne;
  zatim popravka potpisanim javnim vrednostima. Plan: „demonstrirati problem i zašto do njega dolazi“.
- **Heš**: MD5, SHA-1, SHA-256, SHA-512 jedan pored drugog; „proveri preuzeti fajl“ (učenik ubaci fajl, uporedi sa
  objavljenim hešom; drugi fajl sa jednim izmenjenim bajtom); pomen kolizija MD5.
- **Eliptičke krive**: mala kriva nad F_p (npr. p = 97), sabiranje tačaka grafički, skalarno množenje, ECDH i ECDSA sa
  malim brojevima; veza sa bitkoinom samo u tekstu.
- **Base64** kao poseban alat u `crypto_modern` (danas je u dekoderu payload-a): kodiranje RSA šifrata za prenos.
- **qtype**: novi `calc` id-jevi (AES runda, `ecdh` tačka, `mitm` tajne), lični parametri iz `generator.php`.

### C3: Steganografija (`0.5.0`, M)

- **LSB u slici**: učenik učitava PNG (ili koristi priloženu), sakriva tekst u najniže bitove, vidi razliku u
  histogramu i uvećanju; izvlačenje poruke iz slike sa ličnom porukom (flag). Sve u canvas-u, ništa se ne šalje.
- **Razmaci u tekstu** (kao SNOW): poruka u razmacima i tabovima na kraju redova.
- **qtype**: `personal flag` sakriven u slici koju server generiše po učeniku. **[dizajn]**: generisanje PNG-a u PHP-u
  (GD) ili u pregledaču iz semena (ali onda flag ne sme da se izvede u pregledaču).

### C4: PKI: sertifikati, GnuPG, OpenSSL (`0.6.0`, L) **[dizajn]**

- **Pregled sertifikata**: učitavanje PEM/DER (i priloženi primeri), prikaz polja (subject, issuer, rok, javni ključ,
  `keyUsage`, `extendedKeyUsage`, `subjectAltName`, potpis), **lanac** do korenskog CA, provera roka i imena, **CRL/OCSP**
  (opozvan sertifikat), formati PEM, DER, PFX/PKCS#12, CSR. Zadaci tipa „koji je od ovih sertifikata lažan i zašto“.
- **GnuPG simulacija**: generisanje para ključeva (mali RSA ili Ed25519 preko WebCrypto), izvoz javnog ključa, potpis i
  šifrovanje dokumenta, provera potpisa. Plan: „učenici rade u paru, razmenjuju javne ključeve i potpisane dokumente“;
  vidi pitanje u C1 o paru.
- **OpenSSL i ACME**: komande se mogu raditi u ShellLab-u (`openssl`, `gpg`, `sha256sum`), vidi
  `moodle-filter_shelllab/TODO.md`; ovde samo vizuelni tok Let's Encrypt-a (zahtev, izazov HTTP-01, izdavanje).
- **Pitanje za maintainera**: parsiranje X.509 (ASN.1/DER) sopstvenim malim parserom ili biblioteka (npr. `asn1js` +
  `pkijs`, MIT, ~200 KB).

### C5: Napadi na lozinke i kontrola pristupa (`0.6.0`, M)

- **Napad rečnikom i grubom silom** (`password_lab` alat `crack`): server za učenika generiše listu korisnika sa
  heševima (nesoljeni MD5/NTLM, soljeni SHA-256, bcrypt sa malim cost-om); učenik bira rečnik (priloženi mali), pravila
  (veliko slovo, broj na kraju) ili grubu silu do dužine N; alat pokazuje broj pokušaja i procenjeno vreme; razbijene
  lozinke su flag. Plan: Ophcrack, PwDump, John the Ripper.
- **Responder (LLMNR/NBT-NS) simulacija**: log sa NetNTLMv2 hešom koji se predaje „John-u“ iz istog alata; objašnjenje
  zašto ime nije razrešeno preko DNS-a i kako se isključuje LLMNR.
- **Matrica kontrole pristupa**: korisnici × resursi × prava (r/w/x, read/modify/full); zadatak da se dodele prava po
  opisu posla uz minimalne privilegije; prikaz iste matrice kao ACL (po resursu) i kao lista prava (po korisniku).
  qtype korak `select_items` ili novi `matrix` (skup trojki).
- **AAA i 2FA**: tok sa TOTP (postoji) i push obaveštenjem, kao kratka analiza.

### C6: Mrežna bezbednost (`0.7.0`, L) **[dizajn]**

- **Mrežna barijera**: lista pravila (redosled, akcija, protokol, izvor, odredište, port, stanje), pa test paketi
  (učenik ih pušta i vidi koje pravilo ih hvata); zadatak „dozvoli samo HTTP/HTTPS ka DMZ-u, SSH samo iz admin mreže“;
  stateful i stateless razlika. qtype: skup test paketa sa očekivanim ishodom (server proverava pravila učenika).
- **ARP spoofing i MITM**: dva klijenta i ruter, ARP tabele pre i posle lažnih odgovora, put saobraćaja; zaštita
  (statički ARP, DAI). **Lažiranje MAC adrese** (port security ga hvata).
- **Proksi**: direktni i reverzni proksi kao dijagram toka zahteva sa zaglavljima (`X-Forwarded-For`).
- **WEP slabost**: ponovljen IV, XOR dva paketa; zatim WPA2 4-way handshake i napad rečnikom na handshake (kao C5).
- **TLS rukovanje**: koraci TLS 1.3 sa sertifikatom (veza sa C4).
- **Pitanje za maintainera**: firewall, ARP i proksi bi mogli da idu u NetLab (već ima ACL, NAT, sniffer i uređaje),
  a CyberLab da ostane na analizi i kriptografiji. Predlog: firewall pravila i ARP MITM u NetLab
  (`moodle-filter_netlab/TODO.md`, deo ZIS), CyberLab samo WEP/WPA2 i TLS kao kripto analiza.

### C7: Veb aplikacije i OS (`0.7.0`, M)

- **CSRF** (`appsec_csrf`, napadni i popravi): banka sa formom za prenos, napadačka stranica sa skrivenom formom;
  popravka: CSRF token, `SameSite` kolačić, provera `Origin`. Pokriva i Veb programiranje III.
- **Ojačavanje veb servera**: simulirana konfiguracija (Apache/nginx stil) sa listanjem direktorijuma, `ServerTokens`,
  `server-status`, nepotrebnim modulima, logovanjem; učenik isključuje rizike, provera zaglavljima i odgovorima.
  Plan: „zaštita veb servera“.
- **Eskalacija privilegija**: analiza (SUID binarni fajl, `sudo` pravilo, upisiv cron skript) nad simuliranim
  spiskom; vezano za ShellLab gde se može i izvesti.
- **Zlonamerni softver**: kartice uzoraka (ponašanje, IOC: heš, domen, registry ključ) i zadatak klasifikacije (virus,
  crv, trojanac, ransomware, backdoor, spyware); analiza `forensics_logs` sa C2 saobraćajem.
- **Rezervne kopije i šifrovanje**: scenario ransomware napada i oporavka (3-2-1 pravilo), zadatak izbora strategije.
- **OAuth 2.0**: tok authorization code sa PKCE korak po korak, i greška `redirect_uri` kao napad.

### C8: Uvod u bezbednost (`0.8.0`, S)

- **Faze napada**: kartice akcija napadača koje učenik raspoređuje u faze (izviđanje, skeniranje, sticanje pristupa,
  održavanje, brisanje tragova; ili MITRE ATT&CK taktike); qtype korak `select_items` po fazi ili novi `order`.
- **Prijava incidenta**: scenario (phishing klik, zaraženi računar), učenik popunjava prijavu (vrsta incidenta,
  vreme, uticaj, mere) po obrascu nacionalnog CERT-a; nastavnik ocenjuje ručno ili po poljima.

### C9: Preseti po planu i banka pitanja (S)

- Grupa preseta **„Zaštita IS IV (plan 2024)“** redom vežbi iz plana: steganografija, supstitucione šifre (Cezar,
  Plejfer), transpozicione šifre, kriptoanaliza Vižnera, AES, modularna aritmetika, RSA, Diffie-Hellman + MITM, heš,
  ECDSA, sertifikati, GnuPG, lozinke, napadi na lozinke, kontrola pristupa, barijera, sniffing, WEP/WPA2, backdoor i
  malware (analiza), phishing, rezervne kopije i šifrovanje, SQL injection, XSS, zaštita veb servera.
- Banka pitanja (XML, `examples/zis-4/`, export-ignore): po temi 5–8 pitanja sa ličnim vrednostima; za temu 1 kratki
  testovi koje plan navodi (vrste napada, faze, lanac odgovornosti, CERT, zakoni, vrste hakera, etičko hakovanje).

---

## 3. Redosled

| Verzija | Faze | Zašto |
|---|---|---|
| `0.4.0` | C1 | najveći broj vežbi iz plana, mali posao |
| `0.5.0` | C2, C3 | tema 2 ima 18 časova vežbi |
| `0.6.0` | C4, C5 | PKI je cela tema bez pokrivenosti; lozinke su vežbe sa VM-om koje se ovako mogu bezbedno pripremiti |
| `0.7.0` | C6 (posle dogovora sa NetLab-om), C7 | mreža i veb |
| `0.8.0` | C8, C9 | uvod i zaokruživanje |

## 4. Pre početka

1. Issue „CyberLab i plan Zaštite IS“ sa §1 i §3; dizajn-komentari za C1 (par), C3 (generisanje slike), C4 (X.509
   biblioteka), C6 (podela sa NetLab-om).
2. Svaki novi modul: Node test sa poznatim vektorima (NIST za AES i SHA, RFC 6238 za TOTP), test u pravom pregledaču,
   PHP `generator.php` i `grader.php` za lične vrednosti, stringovi u `en`, `sr_lt`, `sr_cr`.
