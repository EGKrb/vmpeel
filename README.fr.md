# vmpeel

[English](README.md) · **Français** · [Site](https://egkrb.github.io/vmpeel/)

Dévirtualisation de VMProtect 3.x par plusieurs moteurs derrière une même interface, et les outils pour atteindre
d'abord le code protégé (le projet s'appelle vmp-fusion en interne : ses commandes sont `vmpfuse.py` et
`vmpfuse-vtil`) :

| Moteur / outil | Type | VMProtect | Arch | Sortie |
|---|---|---|---|---|
| NoVmp (`vmpfuse-vtil novmp`) | statique, VTIL | 3.0 – 3.5 | x64, x86 | `.vtil` |
| thresh (`thresh`, `reduce`) | statique, passes VTIL | — | x64 | `.vtil` réduit |
| MogVMP (`vmpfuse-vtil mog`) | statique, remill / LLVM | 3.0 – 3.5 | x86 | IR LLVM |
| moteur dynamique (`vmpfuse.py dyn`) | Unicorn + Triton | 3.0 – 3.12 | x86, x64 | expression ou flot de contrôle, IR LLVM |
| dépaqueteur (`vmpfuse.py unpack`) | chargeur Windows émulé | tous | x86, x64 | instantané, PE dépaqueté avec ses imports |
| peel (`vmpfuse.py peel`, `vmpfuse-vtil peel`) | identify / unpack / auto | tous | natif, .NET, Java, Python, scripts | couches, indices, fichiers nettoyés |
| Hyperion (`vmpfuse.py hyperion`) | statique, carte sur disque | — (Byfron) | x64 | carte de dispatch par bandes, profils des handlers, pages (pas encore de levage) |

`vmpfuse.py devirt` analyse une image, lit la famille VMProtect de chaque entrée de VM et envoie chaque VM aux
moteurs qui la traitent, en passant de l'un au suivant en cas d'échec. Une image Hyperion (Byfron) est reconnue et
part dans la branche `hyperion` à la place (sa carte de dispatch par bandes ; voir plus bas).

vmpeel fait aussi partie de [Fathom](https://github.com/EGKrb/Fathom), le débogueur basé sur x64dbg (comme son
sous-module `vmpeel`, livré dans sa release) : `vmpeel.scan`, `vmpeel.devirt`, `vmpeel.identify` et `vmpeel.peel`
travaillent sur le module débogué, lu en mémoire.

## Installer une release

Les [releases](https://github.com/EGKrb/vmpeel/releases) contiennent `vmpeel_<version>.zip` (Windows x64) : les
moteurs natifs dans `dist\` (`vmpfuse-vtil.exe` x64, `vmpfuse-vtil32.exe` x86, `vmpfuse-mog.exe` et ses
sémantiques remill) et la partie Python (`vmpfuse.py`, `src\py\`). Extrayez-le, puis créez son environnement
Python (Python 3.10 ou plus récent ; `vmpfuse-vtil peel` utilise le `.venv` situé à côté de `dist\`, ou
`%VMPFUSE_PYTHON%`) :

```powershell
py -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe vmpfuse.py devirt <image>
dist\vmpfuse-vtil.exe scan <image> -json
```

Les étapes LLVM du moteur dynamique (optimiser l'IR, compiler les vérifications) cherchent `opt` et `clang` de
LLVM 17 dans `%VMPFUSE_OPT%` / `%VMPFUSE_CLANG%`, `~\remill-deps\install\bin` ou le `PATH` ; sans eux, les
expressions et le flot de contrôle sont quand même retrouvés.

`tools\make-release.ps1 -Version <v> -RemillDeps <superbuild>` construit une telle release : les trois moteurs
sont recompilés depuis un lecteur substitué (`subst`), `vmpfuse-vtil` x64 et x86 sans le chemin des sources
compilé dedans, et `vmpfuse-mog.exe` avec le superbuild remill indiqué, qui doit lui-même avoir été compilé sous
un chemin qui ne nomme aucun utilisateur (ses chemins LLVM et remill sont compilés dedans : le `build.ps1` de
fathom-remill lancé depuis un lecteur substitué). Le script vérifie ensuite qu'aucun exécutable ne contient le
chemin du profil utilisateur.

## Compiler

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1 -Target x64       # dist\vmpfuse-vtil.exe
powershell -ExecutionPolicy Bypass -File build.ps1 -Target x86       # dist\vmpfuse-vtil32.exe
powershell -ExecutionPolicy Bypass -File build.ps1 -Target mog       # dist\vmpfuse-mog.exe (+ semantics\)
powershell -ExecutionPolicy Bypass -File build.ps1 -Target mog-test  # MogVMP + ses tests de référence, lancés par ctest
```

Visual Studio 2022, CMake 3.24+, Ninja ; MogVMP a besoin du superbuild LLVM 17 / remill de fathom-remill
(`-RemillDeps`), dont le moteur dynamique utilise aussi `opt` et `clang` (`%VMPFUSE_OPT%`, `%VMPFUSE_CLANG%`). La
partie Python tourne dans `.venv` (`unicorn`, `triton-library` ; `pefile`, `capstone` pour vmp-lazy-unpack,
optionnel).

### Compiler sous Linux

vmp-fusion compile et tourne aussi sur une toolchain GNU/Linux 64 bits (développé avec GCC 14, testé sous WSL / Ubuntu).

Le moteur Python et `vmpfuse-vtil` — les commandes `scan`, `novmp`, `vmenter`, `dump`, `peel`, `thresh` et `reduce` —
se compilent directement depuis le `CMakeLists.txt` racine :

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build --target vmpfuse-vtil        # -> build/vmpfuse-vtil
```

La partie Python tourne dans un virtualenv (`unicorn`, `triton-library`, `z3-solver`, `capstone`, `keystone-engine`) ;
la récursion native de NoVmp et du moteur demande `ulimit -s unlimited`. (`thresh`/`reduce` réduisent une routine à la
même structure que sous Windows ; la passe finale de l'optimiseur peut laisser quelques instructions de plus ou de
moins — une différence d'ordre d'itération, pas de correction.)

`mog` se compile à part, car il lie remill et LLVM 17, bâtis depuis les sources au préalable :

```sh
scripts/build-mog-linux.sh           # bâtit LLVM 17 + remill (heures, ~25-40 Go) puis -> dist/vmpfuse-mog
scripts/build-mog-linux.sh --help    # --jobs, --work, --remill, --deps-only, --mog-only, --rebuild-deps
```

Il faut `gcc-14`/`g++-14` (GCC 15 ne compile pas LLVM 17), CMake, Ninja, git et xz. Le superbuild des dépendances est
la partie longue, à ne faire qu'une fois ; la compilation de LLVM est gourmande en mémoire, donc le script se limite à
deux jobs parallèles par défaut (à relever avec `--jobs` si tu as la RAM) et il est incrémental, donc une exécution
interrompue peut simplement être relancée. mog lie un remill bâti depuis les sources en sous-répertoire (la branche GNU
de `mog/CMakeLists.txt`, `-DREMILL_DIR=`), la forme que MogVMP utilise lui-même sous Linux.

## Commandes

```text
vmpfuse-vtil scan    <image> [-json]                 entrées de VM et leur famille (3.0-3.5 / 3.6-3.12)
vmpfuse-vtil vmenter <image> [-vms rva...] [-json]   la structure de chaque entrée de VM (tout 3.x, x86 ou x64, avec l'un ou l'autre build)
vmpfuse-vtil novmp   <image> [...]                   NoVmp (les entrées 3.6+ sont refusées avec leur famille)
vmpfuse-vtil mog     <image> [...] -- <options MogVMP>  MogVMP (x86) ; une IR partielle compte comme un échec
vmpfuse-vtil peel    identify|unpack|auto <fichier>  le peel Python, depuis l'interface native

python vmpfuse.py devirt   <image | .snap> [--vms rva...] [--engine auto|novmp|mog|dyn|hyperion] [--chain e1,e2] [--dll dll]
                           [--args n --arg-size 4 --values ... --buffer i=texte --ret-size 4 --max-paths 16]
python vmpfuse.py dyn      <image | .snap> --vm <rva> [--args n ...] [--trace] [--no-loops]
python vmpfuse.py unpack   <exe> [--out f.snap] [--cpuid host|clean]   le chargeur exécuté jusqu'au programme
python vmpfuse.py snapshot <exe> --emulate [--engine builtin|lazy]     la même chose, en instantané
python vmpfuse.py snapshot <exe> -- <args>                             un programme en cours d'exécution (natif)
python vmpfuse.py peel     identify|unpack|auto <fichier>              packers, protecteurs, obfuscateurs, couche par couche
python vmpfuse.py replay   <trace>... --symsize 4                      la moitié symbolique sur les traces de vmp-devirt
python vmpfuse.py hyperion identify|map|pages|handlers <fichier> [--dll dll] [--json]  Hyperion (Byfron) : image, carte des bandes, pages, profils des handlers
```

## L'analyseur de VMENTER (VMProtect 3.0 – 3.12)

`src/vtil/vmenter.cpp` interprète l'entrée de VM de façon abstraite, de son `push imm32` jusqu'au répartiteur, en
suivant les `jmp` / `call rel32`. Registres et emplacements de pile contiennent une valeur inconnue, un registre
d'origine, une constante, un décalage par rapport au RSP d'entrée ou les flags sauvegardés ; le code parasite que
VMProtect intercale n'écrit que des registres morts. Il ne reconnaît pas des formes figées, et lit donc les deux
familles :

* **3.0 – 3.5** : le contexte est une suite de `push r` / `pushf`, le delta de relocalisation est poussé en
  dernier, le handler suivant est calculé avec la clé roulante ;
* **3.6 – 3.12** : une partie du contexte est stockée par `mov [rsp + off], r` par-dessus les emplacements du VIP
  chiffré et de l'adresse de retour (`r12` et `rbp` dans les échantillons x64), le bytecode est lu octet par octet
  et le handler vient d'une table de décalages 32 bits (`lea r, [table]`).

Il rapporte le contexte (`VSP + décalage → registre / flags / reloc`), VSP, VIP et son sens, le début du bytecode
déchiffré, la table des handlers et le premier handler, et la famille (répartition par `table` = 3.6 – 3.12).
`scan` donne la famille de chaque entrée ; `novmp` refuse une entrée 3.6 – 3.12 au lieu d'échouer au fond de son
lifter. Comme l'analyseur lit l'entrée par son sens et non par une signature propre à un build, un build plus récent
à répartition par table est lu par le même chemin ; la borne haute de l'étiquette de famille (`3.6-3.12`, dans
`src/vtil/vmenter.hpp`) est ce que l'outil revendique reconnaître, pas une forme qu'il met en correspondance.

## NoVmp en x86

Le portage x86 de NoVmp (venu de Fathom) dévirtualise désormais VMProtect 3.0.9 x86 (devirtualizeme32 : ses trois
VM enchaînées par leurs appels natifs, 1054 instructions VTIL optimisées en 247, identiques à chaque exécution). Ce
qu'il a fallu :

* entrée de VM : le delta de relocalisation chargé par `mov r32, 0` avec une relocalisation de base ;
  l'auto-référence `lea r32, [propre adresse]` ; la clé roulante mise à jour sur place (`xor r, clé` /
  `xor clé, r`) ;
* handlers : `lea vsp, [vsp ± n]` comme décalage de pile (il était pris pour un accès à la pile, et refusé comme
  décalage) ; les registres de la VM en emplacements de 4 octets en x86 (NoVmp découpait le contexte en 8 octets) ;
* le désobfuscateur : sa vivacité indexait les registres par leur nom 64 bits mais partait des noms 32 bits
  (`ebp`, `esp`), si bien qu'en x86 les écritures dans VSP semblaient mortes et `lea ebp, [ebp + 4]` était
  supprimé — le handler « pop vers registre » ne correspondait alors plus à rien, et 25 des 64 instructions
  virtuelles étaient émises en code natif ;
* VTIL : ses vecteurs de bits symboliques font 64 bits, mais étaient plafonnés à la taille de pointeur de l'hôte
  (32 en x86), que dépassent les produits 64 bits des VM x86 ;
* les distances entre pointeurs de VTIL : deux pointeurs symboliques sont à distance constante seulement si leurs
  x-values (les expressions évaluées sur quelques valeurs par variable, tirées du hash de la variable) diffèrent
  toutes de la même quantité ; celles d'un pointeur 32 bits sont tronquées à 32 bits, donc `x - 0x14` faisait le
  tour pour un petit x et la distance paraissait inconnue. Les hashes sont aléatoires (un bloc hache son adresse
  et une époque aléatoire) : environ une exécution sur dix perdait une trace mémoire, l'adresse de retour d'une
  sortie de VM n'était pas trouvée, la sortie n'était pas reconnue comme un appel natif et le levage s'arrêtait
  (235 ou 849 instructions au lieu de 1054), et la taille optimisée variait (252 à 270). Les écarts sont
  désormais comparés modulo la taille du pointeur (`VTIL-Architecture/symex/pointer.cpp`).

`NOVMP_TRACE=1` liste les instructions virtuelles au fil de leur traduction et affiche la pile d'appels d'une
erreur (rva de `vmpfuse-vtil32.exe`, nommées grâce à `build32\vmpfuse-vtil32.map` ; le build x86 garde les
pointeurs de cadre pour cela).

## Le moteur dynamique

`src/py/vmpfuse/` : Unicorn exécute la fonction protégée ; chaque instruction (les registres avant elle, la mémoire
qu'elle a lue et écrite) est transmise à Triton avec une instruction de retard, qui la rejoue avec les arguments
comme variables symboliques. Un accès mémoire ou un branchement dont l'adresse dépend des entrées est un
branchement virtuel : il devient une contrainte de chemin (`adresse == sa valeur`), le solveur donne des entrées
pour l'autre côté (petites valeurs d'abord), et pour les fonctions sans boucle les chemins sont fusionnés en une
expression, vérifiée contre le résultat concret de chaque exécution, simplifiée (la synthèse de Triton : une MBA
devient `x + y`) et traduite en IR LLVM. Un résultat 64 bits en x86 est lu dans `edx:eax`.

**Flot de contrôle** (`vcfg.py`). Les chemins se multiplient : huit tests d'octets indépendants en donnent 256, une
boucle sur un argument un par nombre d'itérations. Quand une décision revient, le moteur arrête d'explorer et
reconstruit le flot de contrôle à partir de quelques exécutions : chacune est coupée à chaque décision — celles
qui dépendent des entrées, et celles qui dépendent de l'état une fois l'état de la VM symbolique (le test d'un
compteur, une lecture via `serial[i]`). Une décision est un nœud (l'instruction et le VIP de l'instruction
virtuelle), la cible prise une arête, et ce qui s'exécute entre deux décisions le transfert `F(état)` et l'adresse
suivante `H(état)` de l'arête. À un nœud, un emplacement de pile fait partie de l'état s'il y porte les entrées ou
n'y a pas toujours la même valeur à l'arrivée ; les temporaires de la VM qui l'ont (clés, adresses de ses
constantes) restent concrets, pour que leurs lectures ne passent pas pour des décisions — des tours de rejeu fixent
ces ensembles. Le graphe est fermé quand aucun nœud ne peut prendre une cible qu'aucune exécution n'a prise : le
solveur le prouve là où la cible dépend des entrées (teinte suivie le long des arêtes), la dépendance le montre là
où elle n'en dépend pas. Il est vérifié contre l'émulateur sur des entrées explorées et aléatoires, et écrit en IR
LLVM (un bloc par nœud qui choisit sa cible, un bloc par arête), que `opt -O3` (superbuild remill,
`%VMPFUSE_OPT%`) simplifie : `vmp_sum` (Σ i·k pour i < n) devient sa forme close, `vmp_check` (8 tests d'octets,
256 chemins) vient de 3 exécutions. `loops.py` (une boucle résumée à partir d'une exécution) reste le repli, et
`nativeir.py` compile cette IR en DLL (clang + link.exe), que les tests appellent.

**Sortie C** (`to_c.py`). La fonction LLVM dévirtualisée est aussi abaissée en C compilable à côté du `.ll`
(`<rva>.dyn.c`) : les valeurs SSA deviennent des variables, le flot de contrôle des labels et des `goto`, les phi des
copies par prédécesseur — du source lisible sans décompilateur en aval : `vmp_mba` → `return arg1 + arg0;`, `vmp_sum`
sa forme close, `vmp_check` les huit tests d'octets. L'arithmétique est sur les largeurs C naturelles (8/16/32/64),
donc le débordement C correspond à l'IR ; une forme non rendue laisse un `c_note` dans le rapport et le `.ll` en repli.

Ce qui compte avec VMProtect, trouvé à chaque fois sur les échantillons 3.11 :

* **Les programmes empaquetés ont besoin de la mémoire de leur chargeur.** Les VM gardent des pointeurs vers la
  mémoire que le chargeur a allouée : un dump dépaqueté seul plante. L'instantané émulé garde tout le processus
  émulé (voir plus bas).
* **Les VM lisent ce que le chargeur a vu** : le TEB / PEB (numéro de build de l'OS), le CPUID tel qu'il a été
  répondu (la démo lie un programme à sa machine par lui, lu sur chaque processeur tour à tour), et un compteur
  d'horodatage qui ne s'emballe pas.
* **Flags.** VMProtect pousse les flags de ses comparaisons puis les dépile ; là où les flags concrets de Triton
  diffèrent de ceux du processeur (flags indéfinis, IF), seuls ces bits prennent la valeur du processeur — le reste
  reste symbolique.

Portée : les fonctions dont le résultat dépend de leurs arguments (et du contenu de `--buffer`) et qui retournent.
Les appels sortants renvoient 0 et sont listés.

## Le dépaqueteur (`unpack.py`, `winproc.py`)

Le chargeur d'un programme protégé exécuté dans un processus Windows émulé jusqu'au code du programme lui-même —
le remplaçant de vmp-lazy-unpack dans vmp-fusion (toujours utilisable : `snapshot --emulate --engine lazy`). Les
DLL système sont celles de la machine (System32, SysWOW64 pour le x86), mappées et relocalisées avec leurs tables
d'exports ; aucun code de DLL ne s'exécute : chaque export est un piège auquel Python répond, et les appels système
que le chargeur fait lui-même (`syscall` en x64, la passerelle WOW64 en x86) sont numérotés d'après les stubs de la
ntdll mappée. Unicorn tourne à sa propre vitesse entre ces points d'arrêt. Le processus est un processus ordinaire,
non débogué, avec la version d'OS et le CPUID de la machine (`--cpuid clean` pour le CPU d'Unicorn). La fin est la
première exécution de code que le chargeur a écrit hors de sa propre section, gadgets `ret` exceptés (VMProtect
quitte ses VM par des `ret` isolés plantés dans le programme).

Il écrit l'instantané (dont `dyn` part pour émuler), l'image dépaquetée en fichier PE avec son point d'entrée, et
reconstruit les imports que VMProtect a cachés derrière des stubs : chaque `call` / `jmp rel32` du code du
programme (et les appels du code que VMProtect a déplacé dans ses sections) vers les sections du protecteur est
exécuté seul jusqu'à ce qu'il atteigne une API, puis réécrit en `call` / `jmp [emplacement]` d'une nouvelle table
d'imports (via un thunk quand le site ne fait que 5 octets). Un appel terminal `jmp [iat]` devient soit
`push r; call stub` (le stub redépile r), soit `call stub` + un octet parasite (le stub supprime sa propre adresse
de retour par `ret 8`) : les deux sont reconnus d'après l'endroit où l'API retournerait. Sur les échantillons
3.11 : tous les imports du programme (79 / 79 en x64, 75 / 75 en x86, hors les deux marqueurs du SDK), 4 à 5 s par
programme. Ce que le chargeur a écrit est repéré en comparant une page à son premier contenu quand du code s'y
exécute, et non par un point d'arrêt d'écriture : un hook mémoire ferait passer chaque accès par le chemin lent
d'Unicorn, et le chargeur de VMProtect écrit des millions de fois (le temps a été divisé par deux).

## peel (`peel.py`, `layers/`)

Le remplaçant de Disrobe dans la chaîne de vmp-fusion, écrit pour vmp-fusion et indépendant de Disrobe (rien de son
code, de ses données ni de ses sorties n'est utilisé). `identify` nomme le format, le compilateur et chaque
packer, protecteur et obfuscateur qu'il trouve, chacun avec ses indices et un niveau de confiance ; `unpack` retire
une couche ; `auto` les retire toutes, en profondeur d'abord, et écrit `context.json`. Rien du fichier n'est
exécuté :

| Format | Identifié | Retiré |
|---|---|---|
| PE natif | packers et protecteurs par noms de sections, structure (point d'entrée hors du code du programme, code rempli à l'exécution), entropie, chaînes ; VMProtect par l'analyseur de VMENTER ; Hyperion (Byfron) par `tempest` + `.byfron` (`hyperion.py`) ; compilateur par l'en-tête Rich | le chargeur émulé (unpack.py), quel que soit le packer : OEP, dump, imports ; les VM de VMProtect laissées à `devirt` |
| .NET | ConfuserEx (ses constantes, anti-tamper, aplatissement, métadonnées invalides), Obfuscar (son masquage de chaînes), Dotfuscator, SmartAssembly, Babel, Eazfuscator, .NET Reactor, Agile.NET, Crypto Obfuscator, ILProtector, DNGuard, Costura, ILMerge... par leurs marques ; noms brouillés ou d'une lettre ; déchiffreurs de chaînes ; aplatissement du flot de contrôle par switch ; bundles single-file ; mode mixte | entrées de bundle, ressources, assemblys de Costura (décompressés) ; corps de méthodes qu'un initialiseur déchiffre dans sa propre image (anti-tamper : l'initialiseur exécuté sur l'image telle que le chargeur la mappe, les sections réécrites, son appel supprimé ; dans le mode JIT de ConfuserEx, dont un hook sur compileMethod donne les corps au JIT, le hook lui-même est exécuté : l'interpréteur fournit à l'initialiseur sa propre clrjit.dll (getJit, la vtable d'ICorJitCompiler, mémoire native, pointeurs de fonctions et délégués, try/finally), puis compile chaque méthode via le compileMethod que contient alors la vtable, et ce qui atteint le vrai — l'IL, les champs d'en-tête, la signature des variables locales et les clauses lues via ICorJitInfo::getEHinfo — est réécrit ; si le hook ne peut pas s'exécuter, sa table déchiffrée est lue à la place, clés par token et disposition mélangée de l'en-tête déduite de la taille des corps) ; noms renommés (un par nom brouillé et par genre, pour que surcharges et références tiennent, y compris les références que le module fait à ses propres types ; nouvelles métadonnées dans une section à part, `layers/dotnet.py` ; flux en double lus comme le runtime les lit) ; chaînes et constantes numériques déchiffrées par un interpréteur CIL (`layers/cil.py` : classes, structs, méthodes génériques, MemoryStream, décodeurs natifs x86 exécutés par Unicorn, proxys de références suivis, constructeurs statiques dont les appels anti-débogage sont sautés) et les sites réécrits en `ldstr` / `ldc` ; flot de contrôle reconstruit (`layers/cflow.py` : l'état du répartiteur suivi par interprétation abstraite, prédicats natifs exécutés, la méthode réémise avec ses blocs reliés et ses clauses d'exception déplacées) |
| Java | Allatori, Zelix KlassMaster, DashO, Stringer, renommage ProGuard / R8, Paramorphism, Branchlock... ; aplatissement du flot de contrôle par switch ; jars dans un exe (Launch4j, exe4j, JSmooth, Jar2Exe) ; jars imbriqués | le jar extrait de l'exe, les jars imbriqués ; chaînes déchiffrées par un interpréteur de bytecode JVM (`layers/jvm.py` : clés tirées de la pile d'appels, initialiseurs statiques, concaténation de chaînes par invokedynamic) et les sites réécrits en `ldc_w`, longueur du code et stack maps inchangées ; méthodes aplaties reliées (`layers/jflow.py` : chaque goto vers le répartiteur pointé sur le bloc qu'il choisit ; l'entrée, qui tombe dans le répartiteur, reçoit les écritures que le répartiteur ferait et un goto vers son cas, le code est redisposé — branchements, alignement des switch, table d'exceptions, deltas de StackMapTable, tables de lignes et de variables locales déplacées avec leurs instructions — pour que la classe reste vérifiable sans nouvelles frames) |
| Android | packers par leurs bibliothèques (Jiagu, Bangcle, SecNeo, Ijiami, Legu, Baidu, Alibaba...), dex dans les assets | les fichiers dex |
| Python figé | PyInstaller (modules chiffrés compris), py2exe, cx_Freeze, Nuitka, PyOxidizer, PyArmor | les scripts et modules PYZ de PyInstaller en .pyc avec l'en-tête de leur Python (tables lues par un lecteur marshal maison, jamais `marshal.loads`) ; les modules chiffrés de PyInstaller 3.x à 5.x (`--key` : AES-CTR, AES-CFB8) déchiffrés, la clé trouvée dans pyimod00_crypto_key (`layers/aes.py`) |
| scripts | PowerShell (jetons et lanceurs d'Invoke-Obfuscation), JavaScript (javascript-obfuscator / obfuscator.io, packer de Dean Edwards, JSFuck, aaencode, jjencode), VBScript (chaînes Chr), Microsoft Script Encoder (VBE, JSE), batch (DOSfuscation), Python (couches exec, PyArmor), shell, HTML / HTA | chaque couche : expressions constantes repliées sur place, littéraux de chaînes tenus comme jetons pour qu'aucune règle n'atteigne leur intérieur ; ce que reçoit un évaluateur (Invoke-Expression, -EncodedCommand, eval, Execute, exec, cmd /c...) devient la couche suivante ; Python par son propre `ast`, sur une liste blanche de fonctions pures ; le tableau de chaînes de javascript-obfuscator (sa rotation évaluée, encodages Base64 / RC4, alias, wrappers enchaînés, index déplacés dans des objets, nombres transformés en expressions), aplatissement du flot de contrôle et objets proxy (`layers/jsobf.py`), vérifiés contre javascript-obfuscator 5 lui-même ; le Script Encoder décodé avec les tables lues dans l'encodeur de Windows |
| archives | zip, gzip, bzip2, xz | leurs fichiers |

Les interpréteurs n'exécutent que ce dont les déchiffreurs ont besoin et s'arrêtent sur tout le reste : le site
reste alors tel quel. Seuls les déchiffreurs sont repliés — un appel dont la méthode fait des xor sur des éléments
de tableau ou appelle des méthodes de décodage (ou un décodeur générique) — et un appel qui affecterait un champ
statique que le programme affecte lui-même est laissé tel quel.

## Hyperion (Byfron)

`hyperion.py` est la première version de la famille : elle lit une installation Roblox protégée Hyperion telle
qu'elle est sur le disque, sans rien exécuter.

* l'EXE (`RobloxPlayerBeta.exe`) : un `.text` de code chiffré par pages de 4 Ko, une section `tempest` (un magique
  de 4 octets par build, `0x83e11343` dans le build `dd5930ab197f4590`), un enregistrement `.byfron` qui nomme la
  DLL et `run` ;
* la DLL (`RobloxPlayerBeta.dll`) : le moteur lui-même, dans une section `.byfron` exécutable (~15 Mo).

`hyperion identify` distingue l'EXE de la DLL et imprime les indices ; `peel identify` les rapporte tous deux
comme Hyperion (Byfron). `hyperion map <dll>` lit la chaîne de dispatch par bandes de la DLL : le `.text` de l'EXE
est découpé en bandes de 2 Mo et la DLL répète un test par bande, sous trois écritures :

```text
simple   add r, -band_base | lea r, [rX - band_base]   cmp r, span - 1   jbe handler   (ou : ja next, le handler est le fall-through)
espacé   idem, avec 1..16 octets de code étranger entre l'add et le cmp
muté     la valeur comparée est calculée à l'exécution depuis des immédiats et deux slots clés du contexte
         de dispatch ([rbp+0x158], [rbp+0x188] dans dd59) : mov/xor/rol/sub/imul/movsxd, puis add r, <source
         de page> ; cmp r, 0x1fffff ; jbe handler - la base n'est jamais écrite
```

`map` renvoie chaque bande (base, span, RVA des handlers, sites des tests et sens du saut) et le résumé du
solveur des tests mutés (sites, résolus, les deux clés résolues). `hyperion pages <exe> --dll <dll>` donne à
chaque page `.text` son entropie, sa bande et le premier handler de la bande, et les pages qu'aucune bande ne
couvre. `hyperion handlers <dll>` profile les handlers : un handler n'est pas un interpréteur de bytecode, c'est
l'entrée d'une chaîne SSE2 aplatie (rotations, xor, add, produits 32x32->64 sur l'état en `[rbp+0xa0]` /
`[rbp+0xb0]`, branches opaques, `jmp` vers le bloc suivant) qui aboutit à un épilogue commun (repose de l'état,
longueur de flux, appel de la boucle de XOR) - un pas de flux de type ChaCha du chiffrement de page ; le profil
donne l'étendue de chaque entrée, le mélange d'instructions, les slots du contexte, les écritures et la sortie.
`devirt` sur une image Hyperion identifie, lit la carte et écrit `hyperion.json` avec `"complete": false` et
`"lift": {"implemented": false, ...}` : les handlers sont profilés, leur sémantique n'est pas levée. Sur le build
`dd5930ab197f4590`, la chaîne a 214 tests (207 simples/espacés + 7 mutés résolus sur 31, clés
`[rbp+0x158]=0xb7d93b82`, `[rbp+0x188]=0x8953606c`), 53 bandes, et couvre 26 937 des 26 937 pages (première bande
0x1000 et bande 0x5a01000 incluses) ; les 214 handlers font 21 058 instructions, 78,7 % vectorielles, toutes
finissant par un `jmp`.

## Repli (`vmpfuse.py devirt`)

| Famille | Chaîne |
|---|---|
| 3.0 – 3.5 | `novmp` → `mog` (x86) → `dyn` |
| 3.6 – 3.12 | `dyn` → `mog` (x86, en dernier recours) |
| inconnue | `dyn` → `mog` (x86) |
| Hyperion (Byfron) | `hyperion` : la carte de dispatch par bandes et les profils des handlers, pas encore de levage (`complete: false`) |

`devirt` lit l'image telle qu'elle est sur le disque. Quand le fichier est compressé son code n'y est pas encore,
donc `scan` ne trouve aucune entrée de VM — `devirt` le **dépaquette alors automatiquement** (son chargeur émulé) et
scanne l'image extraite : un `.exe` empaqueté marche directement, `devirt <exe_packé>`. `--no-auto-unpack` garde
l'ancien comportement, et `vmpfuse.py unpack <exe> --out <nom>.snap` puis `devirt <nom>.snap` fonctionne toujours.
VMProtect 3.12 est couvert : c'est la même VM à répartition par table que 3.6 – 3.11 (`tests/data/vmp312/`,
ci-dessous). VMProtect 3.13 et les versions suivantes n'ont pas été testés.

MogVMP sur une VM 3.11 s'arrête avant le VMEXIT et écrit quand même une IR partielle avec le code de sortie 0 ;
`vmpfuse-vtil mog` la rapporte comme `"partial": true`, un échec, et la chaîne passe au suivant. `--engine` lance
un seul moteur, `--chain` remplace les chaînes. Le rapport (`devirt.json`) liste chaque tentative.

## Tests

```powershell
.venv\Scripts\python.exe -I tests\test_vmpfuse.py -v       # analyseur, NoVmp32, moteur dynamique, dépaqueteur, peel, pilote
.venv\Scripts\python.exe -I tests\test_hyperion.py -v      # Hyperion : identification, carte des bandes, clés mutées, profils des handlers, pages
powershell -ExecutionPolicy Bypass -File build.ps1 -Target mog-test
```

La CI (`.github/workflows/ci.yml`) compile `vmpfuse-vtil` x64 et x86, lance le test de l'émulateur et
`tests/test_vmpfuse.py` sur un runner Windows ; les tests qui demandent les vrais obfuscateurs
(`realtools.py setup`) ou MogVMP y sont sautés.

* `tests/test_vmpfuse.py` : l'analyseur de VMENTER sur 3.0.9 x86 et 3.11 et 3.12 x86 / x64 avec les deux builds ;
  NoVmp32 sur 3.0.9 ; les six échantillons de vmp-devirt rejoués, chaque expression **prouvée** égale à sa source C
  par le solveur ; `vmp_mba` prouvée égale à `x + y` (x64, x86) en 3.11 et en 3.12 ; `vmp_sum` reconstruite et son IR compilée et
  exécutée contre `n (n - 1) / 2 * k` jusqu'à n = 123457 (x64, et x86 avec son résultat 64 bits) ; `vmp_check`
  reconstruite à partir de 3 exécutions et son IR exécutée sur 22 000 numéros de série contre la source C ; le
  dépaqueteur sur le packer jouet de `tests/tools/xorpack.py` (point d'entrée et code à l'octet près, x64 et x86)
  et sur VMProtect 3.11 (chaque import retrouvé) ; VMProtect 3.12 (x64, x86 : dépaqueté, scanné en `3.6-3.12`,
  `vmp_mba` dévirtualisée en `x + y`) ; un instantané natif ; le pilote ; peel — chaque assembly, jar et
  script réécrit exécuté et comparé à l'original :
  * avec les vrais outils, compilés depuis leurs sources par `tests/tools/realtools.py setup --obfuscar <src>
    --pyinstaller <src> --python <un Python avec les dépendances de PyInstaller> --confuserex <src>
    --jsobfuscator <src> --proguard <src> --proguard-jdk <JDK 21> --pyinstaller5 <src>
    --python-src <sources de CPython 3.12> --pyi5-deps <dossier>` : la sortie d'Obfuscar (noms courts, Unicode et
    coréens, masquage de chaînes) renommée et ses chaînes retrouvées ; ConfuserEx 1.0 dans dix configurations
    (constantes normal / dynamic / x86, flot de contrôle normal / expression / x86, renommage, anti-tamper normal
    et JIT — dont la propre sortie ne tourne pas sur .NET Framework 4.8, son hook étant antérieur à ce JIT, alors
    que la version nettoyée tourne — et son maximum avec métadonnées invalides et proxys de références) retiré ;
    javascript-obfuscator 5 dans dix (tableau de chaînes sans encodage / Base64 / RC4, rotation, wrappers,
    transformation des appels, découpage des chaînes, code mort, aplatissement du flot de contrôle, le préréglage
    d'obfuscation forte) nettoyé — chaque programme nettoyé exécuté et comparé ; ProGuard (par défaut et agressif :
    5 passes d'optimisation, surcharge agressive, réempaquetage) par-dessus un programme aux chaînes chiffrées et
    aux méthodes aplaties : chaînes, flot de contrôle et entrées retrouvés, le jar exécuté ; un programme
    PyInstaller en un seul fichier extrait et son script exécuté ; le chiffrement `--key` de PyInstaller 5.13, sur
    un CPython 3.12.16 compilé depuis ses sources, avec `tests/tools/tinyaes_cng/tinyaes.c` (l'interface de tinyaes
    sur l'AES CNG de Windows, vérifiée contre SP 800-38A) à la place de l'extension tinyaes : ses modules
    déchiffrés et exécutés ; les VBE / JSE du Script Encoder de Windows décodés (et un aller-retour sur un texte
    aléatoire) ;
  * avec des échantillons écrits comme la sortie des outils (`tests/tools/`, pour les outils absents) : renommage
    .NET (`netgarble.py`), chiffrement de chaînes (`netstrings.py`), les constantes de ConfuserEx avec son décodeur
    LZMA (`confuserlike.py`), aplatissement du flot de contrôle par switch (`flatten.py`), Costura ; chiffrement de
    chaînes Java (`javastrings.py`), aplatissement du flot de contrôle Java (`jflatten.py`), un jar dans un exe ;
    couches de scripts (`scriptobf.py`), le tableau de chaînes de javascript-obfuscator, rotation, Base64 / RC4,
    aplatissement et proxys (`jsobfio.py`) ; l'archive de PyInstaller, en clair et chiffrée (`pyfreeze.py`) ; AES
    contre FIPS-197 et SP 800-38A ; un zip.
* `tests/test_hyperion.py` : Hyperion sur des images synthétiques construites dans le test (un EXE avec `tempest` /
  `.byfron`, une DLL avec des tests de bande sous les formes simple, espacée, octobre et mutée et un petit handler
  SSE2) : identification, blocs de bande, table des bandes, résolution des clés des tests mutés, profils des
  handlers, pages, la ligne de commande et la branche `devirt` (avec son statut `lift`).
* `tests/mog/lifter_golden_test.cpp` : les tests de référence de MogVMP sous Windows, lancés deux fois par ctest —
  MogVMP directement et via `vmpfuse-vtil32 mog`.

Données de test : `tests/data/vmp311/` est `vmp_target.c` protégé avec la démo de VMProtect 3.11 (x86, x64 ; les
programmes de la démo ne tournent que sur la machine qui les a protégés, l'émulation n'en est pas affectée), avec
ses dumps dépaquetés ; `tests/data/vmp312/` est la même source protégée avec la démo de VMProtect 3.12 (Ultimate
3.12.0 build 2903), reconstruite par `tests/protect_vmp_target.ps1` ; elle se dépaquète, se scanne en `3.6-3.12`
et dévirtualise `vmp_mba` en `x + y` à l'identique ; `tests/data/native/` est la même source compilée sans VMProtect
(`tests/native/build_plain.cmd`). Les programmes de `tests/tools/` remplacent les packers et obfuscateurs qui ne
sont pas sur la machine (UPX, obfuscateurs Java qui chiffrent les chaînes ou aplatissent le flot de contrôle) :
chacun construit ses échantillons comme les vrais les disposent, et les tests les construisent dans
`tests/.cache` (ceux de .NET et de Java à partir de `tests/native/dotnet/Sample.cs` et de sources générées, avec le
`csc` et le JDK de la machine). Obfuscar, ConfuserEx, javascript-obfuscator, ProGuard, PyInstaller et
PyInstaller 5 eux-mêmes sont utilisés là où `realtools.py setup` les a compilés (PyInstaller 5.7 demande un Python
3.11 ou plus ancien : il ne connaît pas le bytecode de 3.12).

## Licences

Le code propre de vmp-fusion et ses parties NoVmp sont sous GPL-3.0 (`LICENSE.GPL-3.0`), comme NoVmp
([can1357/NoVmp](https://github.com/can1357/NoVmp), GPL-3.0, via le portage x86 de Fathom). Le code tiers garde sa
licence et le droit d'auteur de ses auteurs :

| Composant | Emplacement | Origine | Licence |
|---|---|---|---|
| VTIL-Core | `third_party/VTIL-Core` | [vtil-project/VTIL-Core](https://github.com/vtil-project/VTIL-Core), Can Bölük | BSD-3-Clause |
| NoVmp | `third_party/NoVmp` | [can1357/NoVmp](https://github.com/can1357/NoVmp), Can Bölük | GPL-3.0 |
| thresh | `third_party/thresh` (compilé dans `vmpfuse-vtil.exe` x64) | [godfearingman/thresh](https://github.com/godfearingman/thresh) | aucune publiée |
| MogVMP | `third_party/MogVMP`, `mog/`, `tests/mog/` (`vmpfuse-mog.exe`) | [eversinc33/MogVMP](https://github.com/eversinc33/MogVMP) | aucune publiée |
| VMProtect-devirtualization | `third_party/vmp-devirt`, `tests/data/vmp-devirt/` | [JonathanSalwan/VMProtect-devirtualization](https://github.com/JonathanSalwan/VMProtect-devirtualization), Jonathan Salwan | aucune publiée |
| devirtualizeme32 | `tests/data/mogvmp/` | [Tuts4You DevirtualizeMe VMProtect 3.0.9](https://forum.tuts4you.com/topic/39481-devirtualizeme-vmprotect-309/) | aucune publiée |

thresh, MogVMP, VMProtect-devirtualization et devirtualizeme32 sont publiés par leurs auteurs sans licence : ils
restent les leurs, tous droits réservés, et sont inclus ici sans modification (ou adaptés comme l'indiquent les
fichiers de `src/`, `mog/` et `tests/`) pour compiler et tester vmpeel avec eux ; la GPL-3.0 de ce dépôt ne les
couvre pas. vmp-lazy-unpack (sans licence) n'est pas inclus : il est optionnel et utilisé là où il se trouve. Les
échantillons de `tests/data/vmp311` sont le propre programme de vmpeel (`vmp_target.c`) protégé avec la démo de
VMProtect, et ceux de `tests/data/native` le même programme sans protection.
