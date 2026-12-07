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
`npc-dialogs.tsv`, `npc-paths.tsv`, `npc-corpses.tsv`, `npc-loot.tsv`, `npc-vendors.tsv`, `npc-combat.tsv`
and `summary.txt`. The raw recording in `recordings\` is your own network traffic. Don't share it; the tool
offers to delete it.

## Build

You need Windows and any .NET SDK, which is used only for its C# compiler. The exe targets the
.NET Framework 4.8 that Windows already has.

```powershell
powershell -ExecutionPolicy Bypass -File build.ps1
```

The output is `bin\AO NPC Recorder.exe`.

## Source

- `src/Recorder.cs`: the window, the pktmon start/stop and the automatic mode.
- `src/AoScout.cs`: the reader. It walks the pcapng, rebuilds the TCP streams, inflates
  zlib, splits AO frames and decodes them.
- `third_party/AOtomation.Messaging`: the SmokeLounge AOtomation.Messaging library (WTFPL, see `COPYING`),
  used to decode AO messages. One change: `Encoding.Latin1` became `Encoding.GetEncoding(28591)`, so it
  builds for the .NET Framework.

## License

Public domain ([Unlicense](LICENSE)): use it for anything. The bundled AOtomation.Messaging keeps its own
WTFPL license.
