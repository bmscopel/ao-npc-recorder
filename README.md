# AO NPC Recorder

A small Windows tool for preserving Anarchy Online NPC data. While you play, it records your own PC's
network traffic. When you stop, it reads what the game server sent about the NPCs around you:

- **looks:** body (MonsterData), head, textures, meshes and scale;
- **sightings:** zone and position of every NPC seen, plus the paths they walked;
- **dialogs:** NPC text, the numbered answer options, and the answer you picked;
- **corpses, loot, vendors and fights.**

It is **passive**. Nothing is installed, nothing is sent to any server, and the game client is not modified or
read. It only listens to traffic that already reaches your PC, using `pktmon`, which comes with Windows 10/11.
Other players are never written by name; they show as `other`.

It is made for the official Anarchy Online servers.

## Use

1. Run `AO NPC Recorder.exe` and answer **Yes** to the administrator prompt (pktmon needs it).
2. **Automatic** (default): leave the window open and start the game. Recording starts when
   `Anarchy.exe` or `AnarchyOnline.exe` opens. About 30 s after you close the game, the
   tool reads the recording and opens the results folder.
   **By hand:** press *Start recording* before you log in, play, then press *Stop and read*.
3. Start the recording **before you log in**. If you were already logged in, log out to the character
   screen and back in.
4. The server only sends NPCs near you, so walk around the places you want. Each NPC only has to show
   up once.

Results go to `results\<date-time>\` next to the exe: `npc-looks.tsv`, `npc-sightings.tsv`,
`npc-dialogs.tsv`, `npc-paths.tsv`, `npc-corpses.tsv`, `npc-loot.tsv`, `npc-vendors.tsv`, `npc-combat.tsv`,
`npc-weapons.tsv`, `npc-natural-weapons.tsv` and `summary.txt`. The raw recording in `recordings\` is your own network traffic. Don't share it; the tool
offers to delete it.

## Live preview (optional)

Tick **Live preview** to see results while you still play. Every minute the tool reads what has arrived so far
and writes it to `results\live\` (same files as above). The full recording still comes from pktmon when you stop;
use that one for your final results, not `results\live`, so no NPC is counted twice.

The live preview listens with a Windows raw socket. Windows Firewall only passes it the incoming traffic (what the
game server sends) when the program is allowed in. When you tick the box, the tool asks first and then adds one
inbound rule, `AO NPC Recorder (live preview)`, for this exe only. The rule is removed when you clear the box or
close the window. The tool opens no port and sends nothing. To remove the rule by hand (as administrator):

```
netsh advfirewall firewall delete rule name="AO NPC Recorder (live preview)"
```

NPCs that were already on screen before the preview started are not sent again: change zone or log out to the
character screen and back in.

## Dialogs

Open an NPC's chat window and click answers as usual. `npc-dialogs.tsv` gets one row per step:
`open`, `text` (what the NPC says), `options` (the numbered answers shown), `chosen` (the one you picked)
and `close`.

The server sends one step at a time, so only the branches you click are recorded. To get a whole
dialogue, talk to the NPC again and pick the other answers; the rows of all visits can be merged.
NPC text can contain your own character's name: remove it before you share the file.

## Clothes

The server sends an NPC's textures in two lists, and the outfit can be in either one:

- `textures` in `npc-sightings.tsv`: `place:texture`. All zeros here does not mean the NPC wears nothing.
- `texture_overrides` in `npc-sightings.tsv`, and the `override` rows in `npc-looks.tsv`:
  `material:texture:unknown1:unknown2`. Material names are kept exactly as sent, including trailing spaces.

## Weapons

`npc-weapons.tsv` has one row per weapon an NPC carries, as the server sends it: the NPC, the item id
and its high id, and the QL. Player weapons are never written.

`npc-natural-weapons.tsv` has the attack sets of monsters, which the server sends in a message of their own.

## Read an old recording again

The window has no button for this. In Windows PowerShell, in the folder of the exe, with your recording's folder name in the
last line:

```powershell
$exe = (Resolve-Path 'AO NPC Recorder.exe').Path
$main = [Reflection.Assembly]::LoadFile($exe).GetType('AoScout').GetMethod('Main', [Reflection.BindingFlags]'Static,NonPublic')
$main.Invoke($null, @(, [string[]]@("$PWD\results\reread", "$PWD\recordings\<date-time>")))
```

The new files go to `results\reread\`. It needs no administrator rights.

## Changes

- **v1.5:** packet times are right again. Versions up to v1.4 could stamp messages up to many seconds
  late, in blocks, so waits, combat pace and other timings read from them were wrong. The messages
  themselves were complete. If you kept the raw recordings, read them again with this version (see above).
- **v1.4:** the second clothes list (`texture_overrides`) and monster attack sets (`npc-natural-weapons.tsv`).
  Versions up to v1.3 drop both, so NPCs can look undressed in their results. Also fixed: `chosen` rows in
  `npc-dialogs.tsv` could name the wrong answer, because a client packet captured twice was counted twice and
  moved the later answers one step. If you kept the raw recordings, read them again with this version (see above).
- **v1.3:** NPC weapons (`npc-weapons.tsv`).
- **v1.2:** dialogs work on the current servers. The NPC text and the answer you picked used to be
  missing, because their message layouts changed. The answer is now found even when a packet of your
  own side was missed.
- **v1.1:** optional live preview.

## Build

You need Windows and any .NET SDK, which is used only for its C# compiler. The exe targets the
.NET Framework 4.8 that Windows already has.

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

The output is `bin\AO NPC Recorder.exe`.

## Source

- `src/Recorder.cs`: the window, the pktmon start/stop, the automatic mode and the live preview.
- `src/LiveCap.cs`: the live preview's raw-socket copy of the traffic (pcapng).
- `src/AoScout.cs`: the reader. It walks the pcapng, rebuilds the TCP streams, inflates
  zlib, splits AO frames and decodes them.
- `third_party/AOtomation.Messaging`: the SmokeLounge AOtomation.Messaging library (WTFPL, see `COPYING`),
  used to decode AO messages. One change: `Encoding.Latin1` became `Encoding.GetEncoding(28591)`, so it
  builds for the .NET Framework.

## License

Public domain ([Unlicense](LICENSE)): use it for anything. The bundled AOtomation.Messaging keeps its own
WTFPL license.
