# AAS Lab — admin (GitHub Pages)

A tanári admin felület a **privát adat-repót** kezeli közvetlenül a böngészőből,
a GitHub Contents API-n keresztül. Itt **nincs** saját szerver, és itt **soha**
nem szerepelhet token, jelszó, felhasználói adat vagy napló.

## Használat

1. Nyisd meg: `https://<felhasznalonev>.github.io/aas-lab-admin/`
2. Add meg a **fine-grained PAT** tokent (Contents: *Read and write* a privát
   adat-repóra), az adat-repó tulajdonosát/nevét és a branch-et.
3. Jelentkezz be az admin fiókkal (a privát repó `admin/admin.json` fájlja
   alapján, PBKDF2 ellenőrzéssel a böngészőben).

A token alapból a `sessionStorage`-ban van (bezáráskor törlődik). A „Megjegyzem
ezen a gépen” opció `localStorage`-ba teszi — csak megbízható gépen használd.

## Adat-repó szerkezete

```
systems/aas-lab/
├─ admin/admin.json          # admin fiókok (PBKDF2 hash)
├─ users/<nev>.json          # tanulói fiókok (PBKDF2 hash)
├─ logs/auth-<nap>.json      # belépési napló
├─ logs/vm-<nap>.json        # VM-esemény napló
└─ status/<host>.json        # panel-gép heartbeat
```

## Funkciók

- felhasználók listázása, létrehozása, szerkesztése, tiltása, törlése;
- jelszó beállítás/reset (megerősítő mező + szem ikon, PBKDF2 a böngészőben);
- **kötelező jelszóváltás** be/ki (a labor a következő belépésnél kikényszeríti);
- **VirtualBox csoport** hozzárendelése a userhez (szabad szöveg, pl. `/KOV-05BDC`);
- **user-csoport** (a VirtualBox-csoporttól független címke) megadása: új beírható, meglévő lenyílóból választható, listaszűrés csoportra;
- **CSV tömeges import** letölthető sablonnal (teljes név, felhasználónév, jelszó, csoport);
- **felhasználók importja/exportja** JSON-ban (a PBKDF2 hash-sel együtt, plaintext nélkül);
- napló napok szerint, felhasználónként kinyitható csoportokban;
- **csoportos naplóletöltés** a kiválasztott napra ZIP-ben, felhasználónként külön JSON-fájllal;
- **Figyelő**: felhasználónkénti laborállapot a host heartbeatjéből (a panel
  `status/<host>.json` fájljába írt `labs` mező), a tanulói klienshez hasonló,
  szerep-oszlopos topológiával: kicsi (64×48-as) eszközrajzok, természetes
  SVG-méret, egyértelmű kábelek (2 végpontnál közvetlen vonal, 3+ végpontnál
  hub); bármelyik eszközre kattintva látszik a konfigurációja (szerep, RDP,
  állapot, csatlakozás) és **csak az adott VM** előzménynaplója (utolsó 7 nap);
- napi napló mentése JSON-be userenként, illetve napi napló törlése userenként;
- **Összes napló törlése** a Napló, a Figyelő és az Állapot fülön is (két
  megerősítés, be kell írni: `TORLES`); a Felhasználók fülön nincs ilyen gomb;
- jelenlét (ki van/volt bejelentkezve) és panel-gépek életjele.

## Első beállítás

Ha a privát repóban még nincs `admin/admin.json`, az oldal felajánlja az első
admin fiók létrehozását (ez a repóba commitolja a jelszó PBKDF2 hash-ét).

## Fejlesztés

Ez a mappa a `panel/pages-admin/` forrása; a tartalma kerül a publikus
`aas-lab-admin` repóba. A helyi, szerver-oldali admin (`panel/auth/admin.html`)
ettől külön van, az a panel `/api/admin/*` végpontjait használja.
