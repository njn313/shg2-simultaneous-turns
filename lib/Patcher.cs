// Builds the Shared Turns patch of Shogun 2's empire.retail.dll: human clans that are not at war with each other play
// their turns at the same time (AI turns stay one after another), plus a diagnostics log. Never modifies its input:
// it checks the input is a DLL it builds on, and writes a new file.
//
// Inputs it accepts (anything else is refused):
//  - the original empire.retail.dll of the current Steam build (OriginalSha256);
//  - the 8-player co-op mod (Tasman Modding) built from that original, so both mods can be installed together: the
//    8-player mod first, this one on top. v1.13 (EightPlayerV113Sha256) is the version this build was checked with;
//    any other one (its section .s2mp) is built on too, the installer warns. Build still refuses one that changes
//    a byte this mod patches (ExpectBytes), has data past DataFloor, or jumps back into one of our patches.
// All new code goes into a section of its own (".s2st", appended after the last section; the header has room for
// several more); hooks are relative jumps/calls; data lives in .data's slack from DataFloor on, past the 8-player
// mod's data. Same input -> same output on every PC: no timestamps, no paths, no unordered collections.
using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;

public static class SharedTurnsPatcher {
	public const string OriginalSha256 = "022FAE2E2DA92B59B8B1B8EE52887003C624E3C8ECA060B209F5D792A7F874F5";
	// the 8-player mod version this build was checked with (compat.py, verify_load.ps1): the only officially supported one
	public const string EightPlayerV113Sha256 = "E2AFE95706AAE39B005A23A1046FBC8C1FEB09967883BE6892192BF1F92E2EBE";
	// 8-player mod builds of the original known by name (sha256, version); every version adds its code as .s2mp
	static readonly string[,] EightPlayerKnown = {
		{ "AE3A3F4E25DF8EFC9C0A4BC439AF287507558D65A3191B6F508FDD47ACF56424", "1.4" },
		{ "971C7A955B045433F54161126A6866B3F37541A90CB23B2F3C88DB9A8ECD2280", "1.11" },
		{ "E6722B2088594A31938C50B41848ED1241BBC60C5B0F020D30D7B7B5B0F0E650", "1.12" },
		{ EightPlayerV113Sha256, "1.13" } };
	const string EightPlayerSection = ".s2mp";
	const uint OriginalTextEnd = 0x115A0C3E;   // the original's .text VirtualSize; the 8-player mod adds code past it
	public const string SectionName = ".s2st";
	const uint ImageBase = 0x10000000;
	// .data ends at 11CB152C in the original; the 8-player mod v1.11 / v1.12 grows it to 11CB1910, v1.13 to 11CB1964.
	// Ours start here, leaving it room for later versions, and must stay in the same page (11CB2000 is _RDATA); Build
	// refuses an input whose .data already reaches DataFloor
	const uint DataFloor = 0x11CB1C00;

	// ---- the image being patched (file layout) -------------------------------------------------------------------
	static byte[] b;
	static int peOff, optOff, secTableOff, nSec;
	static uint[] relocVas;   // every address a HIGHLOW relocation rewrites (4 bytes each), sorted
	static readonly List<uint[]> patched = new List<uint[]>();   // (va, length) of every PutBytes, for CheckReentries
	public static string BaseName;
	// the turn mode, chosen at install (every player must choose the same: the DLLs differ): "hybrid" = humans not at
	// war with each other share a turn, a human at war with one of them plays alone; "simultaneous" = every human
	// shares the turn, at war or not (GroupBuild has no war test). Sequential turns are the unmodded game.
	public static string TurnMode = "hybrid";
	// a diagnostics build (install.ps1 -Diagnostics, for chasing one bug with the user): the exit catcher and the
	// hunt's own log lines ("diagnostics build" below); off, the build is byte-identical to one without that code
	public static bool Diagnostics = false;

	static uint U32(int off) { return BitConverter.ToUInt32(b, off); }
	static void Put32(int off, uint v) { Array.Copy(BitConverter.GetBytes(v), 0, b, off, 4); }
	static int SecOff(int i) { return secTableOff + 40 * i; }
	static string SecName(int i) { return Encoding.ASCII.GetString(b, SecOff(i), 8).TrimEnd('\0'); }
	static uint SecVa(int i) { return ImageBase + U32(SecOff(i) + 12); }
	static uint Align(uint v, uint a) { return (v + a - 1) / a * a; }
	static string Sha(byte[] d) { using (var h = SHA256.Create()) return BitConverter.ToString(h.ComputeHash(d)).Replace("-", ""); }

	static void ReadHeaders() {
		peOff = BitConverter.ToInt32(b, 0x3C);
		if (U32(peOff) != 0x4550) throw new Exception("not a PE file");
		nSec = BitConverter.ToUInt16(b, peOff + 6);
		optOff = peOff + 24;
		secTableOff = optOff + BitConverter.ToUInt16(b, peOff + 20);
	}

	static int FindSection(string name) {
		for (int i = 0; i < nSec; i++) if (SecName(i) == name) return i;
		return -1;
	}

	static int VaToOff(uint va) {
		for (int i = 0; i < nSec; i++) {
			uint start = SecVa(i), raw = U32(SecOff(i) + 16);
			if (va >= start && va - start < raw) return (int)(U32(SecOff(i) + 20) + (va - start));
		}
		throw new Exception(string.Format("{0:X8} is not in any section's file data", va));
	}

	// the base relocation table (data directory 5): blocks of (page RVA, size, 16-bit entries type << 12 | offset)
	static void ReadRelocs() {
		uint rva = U32(optOff + 96 + 5 * 8), size = U32(optOff + 96 + 5 * 8 + 4);
		var list = new List<uint>();
		int at = VaToOff(ImageBase + rva), stop = at + (int)size;
		while (at + 8 <= stop) {
			uint page = U32(at), blockSize = U32(at + 4);
			if (blockSize < 8) break;
			for (int e = at + 8; e < at + (int)blockSize; e += 2) {
				int entry = BitConverter.ToUInt16(b, e);
				if (entry >> 12 == 3) list.Add(ImageBase + page + (uint)(entry & 0xFFF));
				else if (entry >> 12 != 0) throw new Exception("unexpected relocation type " + (entry >> 12));
			}
			at += (int)blockSize;
		}
		list.Sort();
		relocVas = list.ToArray();
	}

	// the loader rewrites 4 bytes at every relocation: a patch must not touch any of them
	static void CheckNoReloc(uint va, int len) {
		int lo = 0, hi = relocVas.Length;
		while (lo < hi) { int mid = (lo + hi) / 2; if (relocVas[mid] + 4 <= va) lo = mid + 1; else hi = mid; }
		if (lo < relocVas.Length && relocVas[lo] < va + (uint)len)
			throw new Exception(string.Format("patch {0:X8}+{1} overlaps the relocation at {2:X8}", va, len, relocVas[lo]));
	}

	// ---- writing patches -------------------------------------------------------------------------------------------
	static void ExpectBytes(uint va, params byte[] expected) {
		int o = VaToOff(va);
		for (int i = 0; i < expected.Length; i++)
			if (b[o + i] != expected[i]) throw new Exception(string.Format("{0:X8}: the original bytes differ (wrong game build, or another mod patched it)", va));
	}

	static void PutBytes(uint va, byte[] bytes) {
		CheckNoReloc(va, bytes.Length);
		Array.Copy(bytes, 0, b, VaToOff(va), bytes.Length);
		patched.Add(new uint[] { va, (uint)bytes.Length });
	}

	// The 8-player mod's code jumps back into the game's at many places (its hooks' resume points, the engine functions
	// it calls): none may land inside one of our patches, where it would run from the middle of our jmp. compat.py
	// checks this with a disassembler for the version it is run on; this raw scan of every rel32 call / jmp / jcc in
	// the 8-player mod's code (its .text code past the original end, and .s2mp) covers any version.
	static void CheckReentries() {
		int text = FindSection(".text"), own = FindSection(EightPlayerSection);
		var regions = new uint[][] {
			new uint[] { OriginalTextEnd, SecVa(text) + Math.Min(U32(SecOff(text) + 8), U32(SecOff(text) + 16)) },
			new uint[] { SecVa(own), SecVa(own) + Math.Min(U32(SecOff(own) + 8), U32(SecOff(own) + 16)) } };
		foreach (var r in regions)
			for (uint va = r[0]; va + 5 <= r[1]; va++) {
				int o = VaToOff(va);
				int len = b[o] == 0xE8 || b[o] == 0xE9 ? 5 : b[o] == 0x0F && (b[o + 1] & 0xF0) == 0x80 ? 6 : 0;
				if (len == 0 || va + len > r[1]) continue;
				uint target = unchecked(va + (uint)len + (uint)BitConverter.ToInt32(b, o + len - 4));
				foreach (var p in patched)
					if (target > p[0] && target < p[0] + p[1])
						throw new Exception(string.Format("the 8-player mod's code at {0:X8} jumps to {1:X8}, inside this mod's patch {2:X8}+{3}", va, target, p[0], p[1]));
			}
	}

	// "call expected" at 'at' becomes "call target"
	static void RedirectCall(uint at, uint expected, uint target) {
		int o = VaToOff(at);
		if (b[o] != 0xE8 || unchecked(at + 5 + (uint)BitConverter.ToInt32(b, o + 1)) != expected)
			throw new Exception(string.Format("{0:X8}: expected a call to {1:X8}", at, expected));
		PutBytes(at + 1, BitConverter.GetBytes(unchecked((int)(target - (at + 5)))));
	}

	// "jmp target" over len bytes of whole instructions (the caller checked them with ExpectBytes); the rest are nops
	static void PutJmp(uint at, uint target, int len) {
		PutRel32(at, 0xE9, target, len);
	}

	// "call target" over len bytes of whole instructions (checked with ExpectBytes); the rest are nops
	static void PutCall(uint at, uint target, int len) {
		PutRel32(at, 0xE8, target, len);
	}

	static void PutRel32(uint at, byte opcode, uint target, int len) {
		if (len < 5) throw new Exception("a jmp or call needs 5 bytes");
		var p = new byte[len];
		p[0] = opcode;
		Array.Copy(BitConverter.GetBytes(unchecked((int)(target - (at + 5)))), 0, p, 1, 4);
		for (int i = 5; i < len; i++) p[i] = 0x90;
		PutBytes(at, p);
	}

	// grows .data's VirtualSize (the loader zero-fills past the file data) so that it covers va..va+3
	static void ReserveDataDword(uint va) {
		if (va < DataFloor) throw new Exception(string.Format("{0:X8} is below this mod's data (the game's or the 8-player mod's)", va));
		int i = FindSection(".data");
		uint start = SecVa(i), vs = U32(SecOff(i) + 8), need = va + 4 - start;
		if (va + 4 > SecVa(i + 1)) throw new Exception("data slot runs into the next section");
		if (need > Align(vs, 0x1000)) throw new Exception("data slot would need another page");
		if (need > vs) Put32(SecOff(i) + 8, need);
	}

	// appends a code section (read + execute) with its header in the free space after the section table
	static void AddSection(string name, List<byte> code) {
		uint fileAlign = U32(optOff + 36), sectAlign = U32(optOff + 32);
		uint sizeOfImage = U32(optOff + 56), sizeOfHeaders = U32(optOff + 60);
		if (FindSection(name) >= 0) throw new Exception("the input already has a " + name + " section");
		if (U32(optOff + 96 + 4 * 8 + 4) != 0) throw new Exception("the input is signed (certificate table): not expected");
		int hdr = SecOff(nSec);
		if (hdr + 40 > sizeOfHeaders) throw new Exception("no room for another section header");
		for (int i = 0; i < 40; i++) if (b[hdr + i] != 0) throw new Exception("the next section header slot is in use");
		uint rawPtr = (uint)b.Length, rawSize = Align((uint)code.Count, fileAlign);
		if (rawPtr % fileAlign != 0) throw new Exception("the file does not end on a file-alignment boundary");
		var grown = new byte[rawPtr + rawSize];
		Array.Copy(b, grown, b.Length);
		code.CopyTo(grown, (int)rawPtr);
		b = grown;
		Array.Copy(Encoding.ASCII.GetBytes(name.PadRight(8, '\0')), 0, b, hdr, 8);
		Put32(hdr + 8, (uint)code.Count);                 // VirtualSize
		Put32(hdr + 12, sizeOfImage);                     // VirtualAddress: right after the last section
		Put32(hdr + 16, rawSize);
		Put32(hdr + 20, rawPtr);
		Put32(hdr + 36, 0x60000020);                      // code, execute, read
		nSec++;
		Array.Copy(BitConverter.GetBytes((ushort)nSec), 0, b, peOff + 6, 2);
		Put32(optOff + 56, sizeOfImage + Align((uint)code.Count, sectAlign));
	}

	// ---- a small assembler: raw bytes, rel32 calls/jumps to absolute targets, labels for jumps inside a routine ----
	class Asm {
		public uint Va;
		public readonly List<byte> Bytes = new List<byte>();
		public uint Here { get { return Va + (uint)Bytes.Count; } }
		public void Raw(params byte[] x) { Bytes.AddRange(x); }
		public void Call(uint target) { Raw(0xE8); Rel32To(target); }
		public void Jmp(uint target) { Raw(0xE9); Rel32To(target); }
		void Rel32To(uint target) { Bytes.AddRange(BitConverter.GetBytes(unchecked((int)(target - (Here + 4))))); }

		struct LabelRef { public int Pos; public int Size; public string Name; }
		readonly Dictionary<string, uint> marks = new Dictionary<string, uint>();
		readonly List<LabelRef> refs = new List<LabelRef>();
		public void Mark(string name) { marks[name] = Here; }
		// short jump (opcode + rel8) to a label
		public void J8(byte opcode, string name) { Raw(opcode, 0); refs.Add(new LabelRef { Pos = Bytes.Count - 1, Size = 1, Name = name }); }
		// near jump (opcode bytes + rel32) to a label
		public void J32(string name, params byte[] opcode) { Raw(opcode); Raw(0, 0, 0, 0); refs.Add(new LabelRef { Pos = Bytes.Count - 4, Size = 4, Name = name }); }
		// fills in the label references of the routine just emitted; labels are per routine
		public void Resolve() {
			foreach (var r in refs) {
				uint target;
				if (!marks.TryGetValue(r.Name, out target)) throw new Exception("label " + r.Name + " not marked");
				int d = unchecked((int)(target - (Va + (uint)(r.Pos + r.Size))));
				if (r.Size == 1) {
					if (d < sbyte.MinValue || d > sbyte.MaxValue) throw new Exception("short jump to " + r.Name + " is too far");
					Bytes[r.Pos] = unchecked((byte)(sbyte)d);
				}
				else { var v = BitConverter.GetBytes(d); for (int i = 0; i < 4; i++) Bytes[r.Pos + i] = v[i]; }
			}
			refs.Clear();
			marks.Clear();
		}
	}

	static void SetImm32(Asm a, int pos, uint value) {
		var v = BitConverter.GetBytes(value);
		for (int i = 0; i < 4; i++) a.Bytes[pos + i] = v[i];
	}

	// ---- diagnostics: shared_turns.log ---------------------------------------------------------------------------
	// One line per group-turn, order, battle or desync event, appended to shared_turns.log next to Shogun2.exe. The
	// file is opened, written and closed per line, so a crash loses nothing; the first line of a game launch moves the
	// previous log to shared_turns.log.old. The log only reads game state and feeds nothing back, so it can't
	// desync anything; its timestamps go to the file only, never into the DLL.
	// Line: "2026-10-21 20:31:05.123 T12 ph1 <event> | cur=.. local=.. pb=.. pa=.. l=.. n=3 ended=011 latch=000 [a b c]"
	// (T turn number, ph [world+50h], pb pending-battle state, pa pending action queued, l the +155Fh latch, then
	// the group: ended / latch bits per slot, slot 0 first, and the members). Events whose text starts with '!' are
	// written without the campaign part: no campaign may exist then (campaign construction, desyncs, resyncs).
	// Log(id, a1, a2) is stdcall (ret 0Ch) and keeps every register and the flags, so it can be called anywhere;
	// %f in the event text prints a faction's key ([faction+51Ch] -> engine string: +0 length, +8 wchar_t*; 0 when
	// dead, FUN_105ecef0), %d a number, %b a bool's low byte, taking a1 then a2.
	const string LogBuildTag = "shared turns 0.26 (milestones 1, 2 and 3, milestone 4 part 1, turn modes hybrid / simultaneous, no battle with a target that moved away, members handed to the AI end, the clans of a shared turn at the top of the screen, a member's retreat from a siege, a member disbands only its own agents, a member's order held by a popup with its own pathfinder, no crash at a settlement without a map node, campaign events for members (missions, incidents, dilemmas; one choice open at a time), 8-player mod v1.13, fixes 2-6, 4b and 6b, recruitment cards for members, the group kept in the save, desync fixes (FP pin at the session update, DESYNC lines at most every 10 s), battle / access / pending / diplomacy / attack / message / resume / hud / path log, crash log with 48 stack entries)";
	const uint UiGlobal = 0x11BC8FE4;          // ui; [ui+A98h] model, [model+8] campaign, [model+B0h] local faction
	const uint LogOpenedVa = DataFloor + 0x54;      // 1 once this process has moved the previous log to .old
	const uint LogCloseWaitVa = DataFloor + 0x58;   // 1 once "lead's end turn waits" is logged for the running group
	const uint CreateFileWIat = 0x115A1144;
	const uint WriteFileIat = 0x115A1154;
	const uint CloseHandleIat = 0x115A1158;
	const uint GetLocalTimeIat = 0x115A1264;
	const uint GetModuleFileNameWIat = 0x115A118C;
	const uint MoveFileExWIat = 0x115A1060;
	static readonly string[] LogEvents = {
		"!RESET new campaign",                                              // 0
		"!RESET campaign loaded",                                           // 1
		"START group, lead %f",                                             // 2
		"SOLO %f plays alone",                                              // 3
		"LOAD the tick repeats the turn start (a new campaign's first turn): group start for every member",   // 4
		"END_REQ %f flag %b -> vanilla end turn",                           // 5
		"END_REQ %f flag %b -> already ended",                              // 6
		"END_REQ %f flag %b -> treasury goes negative: PendingBankruptcy",  // 7
		"END_REQ %f flag %b -> end-turn lock set: ignored",                 // 8
		"END_REQ %f flag %b -> ended",                                      // 9
		"LATCH %f end request held until it can end",                       // 10
		"DROP %f handed to the AI or removed: counts as ended",             // 11
		"CLOSE all ended, lead %f can't end yet (waits)",                   // 12
		"CLOSE all ended, lead %f ends the turn",                           // 13
		"TURN_END group, pathfinder set up %d times for members",           // 14
		"SKIP %f already played this round",                                // 15
		"ROUND new round",                                                  // 16
		"MOVE %f accepted, pathfinder kept for %f",                         // 17
		"MOVE %f refused, reasons %d (1 busy, 2 another army's stop shown, 4 not its turn, 8 battle, 16 pending action, 32 MP timer, 64 army state, 0 no path)",   // 18
		"CLICK order type %d, character of %f (this PC only)",             // 19
		"BATTLE new: %f attacks %f",                                        // 20
		"BATTLE kind %d, flags %d (1 autoresolve, 256 human vote)",         // 21
		"BATTLE pre-battle entry for %f, ready %b",                         // 22
		"BATTLE state %d -> %d",                                            // 23
		"BATTLE ready from %f, choice %d",                                  // 24
		// 25..31: the desync fixes, standalone builds only (with the 8-player mod its own routines run instead)
		"!DESYNC detected here during a battle: no kick (mod); %d detections since the last such line (this one included; at most one line every 10 s)",   // 25
		"!DESYNC detected here outside a battle: campaign resync, else the vanilla kick; %d detections since the last such line (this one included; at most one line every 10 s)",   // 26
		"!DESYNC the host drops reported player %d (vanilla kick)",         // 27
		"!DESYNC this PC was reported: it leaves (vanilla kick)",           // 28
		"!RESYNC started, auto-accepted",                                   // 29
		"!RESYNC host pressed Ctrl+Shift+F9",                               // 30 (unused since build 0.17: no key)
		"!RESYNC forced by the host's key",                                 // 31
		"END_MOVES %f resumes an order left from its turn",                 // 32
		"ACCESS %f can't reach its destination with the pathfinder built for %f",   // 33
		"ACCESS pathfinder kept for %f; reachable if the owner let it through: %b (then the declare war / military access popup)",   // 34
		"CLICK pathfinder built for %f, kept for %f (this PC only)",       // 35
		"PENDING push node vtable %d (291491768 move options popup, 291491884 attack popup, 291491328 negotiation), another waiting %b",   // 36
		"PENDING pop node vtable %d, another waiting %b",                   // 37
		"DIPLOMACY negotiation %f with %f",                                 // 38
		"DIPLOMACY %f declares war on %f",                                  // 39
		"ATTACK %f orders an attack on a character of %f: accepted",        // 40
		"ATTACK %f orders an attack on a character of %f: refused",         // 41
		"LOAD a save made during a turn (or a resync) without the group in it: group rebuilt without a turn start, who had ended ends again",   // 42
		"MESSAGE event message sent from %d (return address), check vtable %d says show",          // 43
		"MESSAGE event message sent from %d (return address), check vtable %d says don't show",    // 44
		"DIPLOMACY negotiation %f with %f dropped: another clan's negotiation, dilemma or popup is pending",  // 45
		"DIPLOMACY %f picked a clan in the diplomacy panel while another clan's negotiation, dilemma or popup is pending: no negotiation opened",   // 46
		"RESUME %f carries on with a move the battle interrupted",         // 47
		"LOAD the group from the save: lead %f, %d member slots (who had ended and who played this round are kept)",   // 48
		"REVOLT %f: a revolution started at this member's turn start in a shared turn (it plays its next turn alone)",   // 49
		"SAVE the group goes into the save: lead %f, %d member slots",     // 50
		"ATTACK %f reached where the army of %f stood when the attack was ordered, but that army has moved: no battle",   // 51
		"HUD the top of the screen shows the clans of the shared turn of %f, %d member slots (at most 5 shown; this PC only)",   // 52
		"RETREAT %f retreats from a siege in the shared turn: the pathfinder sees the map as that clan until the battle ends",   // 53
		// 54..57: the crash log (every build since 0.23)
		"!EXCEPTION code %d at %d (in the game's code; addresses at image base 10000000h, decimal)",   // 54
		"!EXCEPTION access (%d: 0 read, 1 write, 8 execute) to %d",         // 55
		"!EXCEPTION stack %d %d",                                           // 56
		"!CRASHLOG exception logger installed %b",                          // 57
		// 58, 59: the route search's missing-node guard (NodeGuard, build 0.25; at most NodeGuardMaxLogged per process)
		"PATH a route search found no map node at a settlement next to the route (search %d, check %d: 1 at the start, 2 along the route): that step is skipped instead of the game's crash (mod)",   // 58
		"PATH that settlement's map position: %d, %d",                     // 59
		// 60..64: the members' campaign events and the held dilemmas (build 0.26)
		"EVENTS %f gets its campaign events in the shared turn, as at a turn of its own: %d (0 none due, 1 mission, 2 dilemma, 3 incident)",   // 60
		"DILEMMA %f gets a dilemma while another choice, popup or battle is open: held until it closes (%d held)",   // 61
		"DILEMMA %f gets its held dilemma now (%d still held)",           // 62
		"DILEMMA %f gets a dilemma while another choice is open and %d are held already: dropped, as the game does",   // 63
		"DILEMMA %f's held dilemma dropped: %d (1 no longer played by a human, 2 the shared turn ended first)",   // 64
	};
	const int LogResetNew = 0, LogResetLoad = 1, LogStart = 2, LogSolo = 3, LogLoad = 4, LogEndVanilla = 5,
		LogEndAlready = 6, LogEndBankrupt = 7, LogEndLocked = 8, LogEndMarked = 9, LogLatch = 10, LogDrop = 11,
		LogCloseWait = 12, LogClose = 13, LogTurnEnd = 14, LogSkip = 15, LogRound = 16, LogMoveOk = 17,
		LogMoveRefused = 18, LogClick = 19, LogBattleNew = 20, LogBattleKind = 21, LogBattleEntry = 22,
		LogBattleState = 23, LogBattleReady = 24, LogDesyncBattle = 25, LogDesyncOther = 26, LogReportHostKick = 27,
		LogReportLeave = 28, LogResyncAuto = 29, LogResyncKey = 30, LogResyncForced = 31, LogEndMoves = 32,
		LogAccessBlocked = 33, LogAccessKept = 34, LogClickPf = 35, LogPendingPush = 36, LogPendingPop = 37,
		LogNegotiation = 38, LogWar = 39, LogAttackOk = 40, LogAttackRefused = 41, LogLoadSave = 42, LogMessageShow = 43,
		LogMessageHide = 44, LogNegotiationDropped = 45, LogNegotiationUiBlocked = 46, LogResumeMembers = 47,
		LogLoadGroup = 48, LogRevolt = 49, LogSaveGroup = 50, LogAttackMoved = 51, LogHud = 52, LogRetreatView = 53,
		LogException = 54, LogExceptionAccess = 55, LogExceptionStack = 56, LogCrashLogInstalled = 57,
		LogNodeSkipped = 58, LogNodeSkippedAt = 59, LogMemberEvents = 60, LogDilemmaHeld = 61, LogDilemmaReleased = 62,
		LogDilemmaFull = 63, LogDilemmaDropped = 64;
	// Log's stack frame (ebp = esp after "sub esp,LogFrame"; pushfd + pushad + return address sit above it)
	const int LogLine = 0x000, LogPath = 0x400, LogOld = 0x810, LogTime = 0xC20, LogWritten = 0xC30,
		LogCamp = 0xC34, LogWorld = 0xC38, LogModel = 0xC3C, LogArgP = 0xC40, LogIdx = 0xC44, LogLineEnd = 0xC48,
		LogHdr = 0xC4C, LogFrame = 0xC50, LogArgs = LogFrame + 0x28;
	// Log's data (event texts, file names) goes after all other code (EmitLogData), so the section's disassembly
	// stays aligned; its "lea reg,[ebx+data-popAt]" offsets are filled in then
	static uint logPopAt;
	static List<KeyValuePair<int, string>> logDataFixes;

	static void LogData(Asm a, byte modrm, string item) {
		a.Raw(0x8D, modrm, 0, 0, 0, 0);
		logDataFixes.Add(new KeyValuePair<int, string>(a.Bytes.Count - 4, item));
	}

	static void D32(Asm a, int v) { a.Bytes.AddRange(BitConverter.GetBytes(v)); }
	static void D32(Asm a, uint v) { a.Bytes.AddRange(BitConverter.GetBytes(v)); }

	// name -> address of every routine in .s2st, for the minidump reader (re\build\dryrun.ps1 writes it to a .map)
	public static readonly List<string> SymbolMap = new List<string>();
	static uint Sym(string name, uint va) { SymbolMap.Add(string.Format("{0:X8} {1}", va, name)); return va; }

	static uint EmitLog(Asm a) {
		logDataFixes = new List<KeyValuePair<int, string>>();
		uint at = a.Here;
		a.Raw(0x9C);                                      // pushfd
		a.Raw(0x60);                                      // pushad
		a.Raw(0x81, 0xEC); D32(a, LogFrame);              // sub esp,LogFrame
		a.Raw(0x8B, 0xEC);                                // mov ebp,esp
		a.Raw(0xFC);                                      // cld
		a.Raw(0xE8, 0x00, 0x00, 0x00, 0x00);              // call $+5
		logPopAt = a.Here;
		a.Raw(0x5B);                                      // pop ebx                 (base for data, IAT and globals)
		a.Raw(0xC6, 0x85); D32(a, LogHdr); a.Raw(0x00);   // mov byte ptr [ebp+LogHdr],0
		// local time "YYYY-MM-DD hh:mm:ss.mmm " (SYSTEMTIME: year, month, day of week, day, hour, min, sec, ms)
		a.Raw(0x8D, 0x85); D32(a, LogTime);               // lea eax,[ebp+LogTime]
		a.Raw(0x50);                                      // push eax
		a.Raw(0xFF, 0x93); D32(a, GetLocalTimeIat - logPopAt);   // call [ebx+GetLocalTime]
		a.Raw(0x8B, 0xFD);                                // mov edi,ebp             (line buffer)
		int[,] fields = { { 0, 4, '-' }, { 2, 2, '-' }, { 6, 2, ' ' }, { 8, 2, ':' }, { 10, 2, ':' }, { 12, 2, '.' }, { 14, 3, ' ' } };
		for (int i = 0; i < fields.GetLength(0); i++) {
			a.Raw(0x0F, 0xB7, 0x85); D32(a, LogTime + fields[i, 0]);   // movzx eax,word ptr [ebp+LogTime+field]
			a.Raw(0xB9); D32(a, fields[i, 1]);            // mov ecx,width
			a.J32("log_dec", 0xE8);                       // call log_dec
			a.Raw(0xB0, (byte)fields[i, 2]);              // mov al,separator
			a.Raw(0xAA);                                  // stosb
		}
		// esi = the event's text: skip id NUL-terminated texts
		LogData(a, 0xB3, "events");                       // lea esi,[ebx+events]
		a.Raw(0x8B, 0x8D); D32(a, LogArgs);               // mov ecx,[ebp+LogArgs]   (id)
		a.Mark("log_skip");
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "log_found");                          // jz log_found
		a.Mark("log_skipz");
		a.Raw(0xAC);                                      // lodsb
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x75, "log_skipz");                          // jnz log_skipz
		a.Raw(0x49);                                      // dec ecx
		a.J8(0xEB, "log_skip");                           // jmp log_skip
		a.Mark("log_found");
		a.Raw(0x8D, 0x85); D32(a, LogArgs + 4);           // lea eax,[ebp+LogArgs+4] (a1)
		a.Raw(0x89, 0x85); D32(a, LogArgP);               // mov [ebp+LogArgP],eax
		a.Raw(0xC7, 0x85); D32(a, LogCamp); D32(a, 0);    // mov dword ptr [ebp+LogCamp],0
		a.Raw(0x80, 0x3E, 0x21);                          // cmp byte ptr [esi],'!'
		a.J8(0x75, "log_ctx");                            // jne log_ctx
		a.Raw(0x46);                                      // inc esi                 (no campaign part)
		a.J32("log_body", 0xE9);                          // jmp log_body
		// campaign part: ui -> model -> campaign -> world; if any is missing the line has none
		a.Mark("log_ctx");
		a.Raw(0x8B, 0x83); D32(a, UiGlobal - logPopAt);   // mov eax,[ebx+ui]
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J32("log_body", 0x0F, 0x84);                    // jz log_body
		a.Raw(0x8B, 0x80, 0x98, 0x0A, 0x00, 0x00);        // mov eax,[eax+0A98h]     (model)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J32("log_body", 0x0F, 0x84);                    // jz log_body
		a.Raw(0x8B, 0x48, 0x08);                          // mov ecx,[eax+8]         (campaign)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J32("log_body", 0x0F, 0x84);                    // jz log_body
		a.Raw(0x8B, 0x91, 0x98, 0x14, 0x00, 0x00);        // mov edx,[ecx+1498h]     (world)
		a.Raw(0x85, 0xD2);                                // test edx,edx
		a.J32("log_body", 0x0F, 0x84);                    // jz log_body
		a.Raw(0x89, 0x85); D32(a, LogModel);              // mov [ebp+LogModel],eax
		a.Raw(0x89, 0x8D); D32(a, LogCamp);               // mov [ebp+LogCamp],ecx
		a.Raw(0x89, 0x95); D32(a, LogWorld);              // mov [ebp+LogWorld],edx
		a.Raw(0xB0, 0x54);                                // mov al,'T'
		a.Raw(0xAA);                                      // stosb
		a.Raw(0x8B, 0x81, 0xA0, 0x14, 0x00, 0x00);        // mov eax,[ecx+14A0h]     (turn counter object; Lua TurnNumber)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "log_turn");                           // jz log_turn
		a.Raw(0x8B, 0x40, 0x08);                          // mov eax,[eax+8]
		a.Raw(0x40);                                      // inc eax
		a.Mark("log_turn");
		a.Raw(0xB9, 0x01, 0x00, 0x00, 0x00);              // mov ecx,1
		a.J32("log_dec", 0xE8);                           // call log_dec
		a.Raw(0x56);                                      // push esi                (event text)
		LogData(a, 0xB3, " ph");                          // lea esi,[ebx+" ph"]
		a.J32("log_str", 0xE8);                           // call log_str
		a.Raw(0x5E);                                      // pop esi
		a.Raw(0x8B, 0x85); D32(a, LogWorld);              // mov eax,[ebp+LogWorld]
		a.Raw(0x8B, 0x40, 0x50);                          // mov eax,[eax+50h]       (turn phase)
		a.Raw(0xB9, 0x01, 0x00, 0x00, 0x00);              // mov ecx,1
		a.J32("log_dec", 0xE8);                           // call log_dec
		a.Raw(0xB0, 0x20);                                // mov al,' '
		a.Raw(0xAA);                                      // stosb
		// the event text, %f / %d take a1 then a2
		a.Mark("log_body");
		a.Raw(0xAC);                                      // lodsb
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x74, "log_tail");                           // jz log_tail
		a.Raw(0x3C, 0x25);                                // cmp al,'%'
		a.J8(0x74, "log_arg");                            // je log_arg
		a.Raw(0xAA);                                      // stosb
		a.J8(0xEB, "log_body");                           // jmp log_body
		a.Mark("log_arg");
		a.Raw(0xAC);                                      // lodsb                   (f or d)
		a.Raw(0x8B, 0x95); D32(a, LogArgP);               // mov edx,[ebp+LogArgP]
		a.Raw(0x83, 0x85); D32(a, LogArgP); a.Raw(0x04);  // add dword ptr [ebp+LogArgP],4
		a.Raw(0x8B, 0x12);                                // mov edx,[edx]
		a.Raw(0x3C, 0x66);                                // cmp al,'f'
		a.J8(0x75, "log_argd");                           // jne log_argd
		a.Raw(0x8B, 0xC2);                                // mov eax,edx
		a.J32("log_fac", 0xE8);                           // call log_fac
		a.J8(0xEB, "log_body");                           // jmp log_body
		a.Mark("log_argd");
		a.Raw(0x3C, 0x62);                                // cmp al,'b'
		a.J8(0x75, "log_argn");                           // jne log_argn
		a.Raw(0x0F, 0xB6, 0xD2);                          // movzx edx,dl            (a bool argument: low byte only)
		a.Mark("log_argn");
		a.Raw(0x8B, 0xC2);                                // mov eax,edx
		a.Raw(0xB9, 0x01, 0x00, 0x00, 0x00);              // mov ecx,1
		a.J32("log_dec", 0xE8);                           // call log_dec
		a.J8(0xEB, "log_body");                           // jmp log_body
		// campaign snapshot and the group
		a.Mark("log_tail");
		a.Raw(0x83, 0xBD); D32(a, LogCamp); a.Raw(0x00);  // cmp dword ptr [ebp+LogCamp],0
		a.J32("log_eol", 0x0F, 0x84);                     // je log_eol
		LogData(a, 0xB3, " | cur=");                      // lea esi,[ebx+" | cur="]
		a.J32("log_str", 0xE8);                           // call log_str
		a.Raw(0x8B, 0x85); D32(a, LogWorld);              // mov eax,[ebp+LogWorld]
		a.Raw(0x8B, 0x40, 0x2C);                          // mov eax,[eax+2Ch]       (current faction)
		a.J32("log_fac", 0xE8);                           // call log_fac
		LogData(a, 0xB3, " local=");                      // lea esi,[ebx+" local="]
		a.J32("log_str", 0xE8);                           // call log_str
		a.Raw(0x8B, 0x85); D32(a, LogModel);              // mov eax,[ebp+LogModel]
		a.Raw(0x8B, 0x80, 0xB0, 0x00, 0x00, 0x00);        // mov eax,[eax+0B0h]      (local faction)
		a.J32("log_fac", 0xE8);                           // call log_fac
		LogData(a, 0xB3, " pb=");                         // lea esi,[ebx+" pb="]
		a.J32("log_str", 0xE8);                           // call log_str
		a.Raw(0x8B, 0x8D); D32(a, LogCamp);               // mov ecx,[ebp+LogCamp]
		a.Raw(0x8B, 0x81, 0xA4, 0x14, 0x00, 0x00);        // mov eax,[ecx+14A4h]     (pending battle)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "log_pb");                             // jz log_pb
		a.Raw(0x8B, 0x40, 0x50);                          // mov eax,[eax+50h]       (its state)
		a.Mark("log_pb");
		a.Raw(0xB9, 0x01, 0x00, 0x00, 0x00);              // mov ecx,1
		a.J32("log_dec", 0xE8);                           // call log_dec
		LogData(a, 0xB3, " pa=");                         // lea esi,[ebx+" pa="]
		a.J32("log_str", 0xE8);                           // call log_str
		a.Raw(0x8B, 0x8D); D32(a, LogCamp);               // mov ecx,[ebp+LogCamp]
		a.Raw(0x8B, 0x81, 0xA8, 0x14, 0x00, 0x00);        // mov eax,[ecx+14A8h]     (pending actions)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "log_pa");                             // jz log_pa
		a.Raw(0x83, 0x38, 0x00);                          // cmp dword ptr [eax],0   (list head)
		a.Raw(0x0F, 0x95, 0xC0);                          // setne al
		a.Raw(0x0F, 0xB6, 0xC0);                          // movzx eax,al
		a.Mark("log_pa");
		a.Raw(0xB9, 0x01, 0x00, 0x00, 0x00);              // mov ecx,1
		a.J32("log_dec", 0xE8);                           // call log_dec
		LogData(a, 0xB3, " l=");                          // lea esi,[ebx+" l="]
		a.J32("log_str", 0xE8);                           // call log_str
		a.Raw(0x8B, 0x8D); D32(a, LogCamp);               // mov ecx,[ebp+LogCamp]
		a.Raw(0x0F, 0xB6, 0x81, 0x5F, 0x15, 0x00, 0x00);  // movzx eax,byte ptr [ecx+155Fh]
		a.Raw(0xB9, 0x01, 0x00, 0x00, 0x00);              // mov ecx,1
		a.J32("log_dec", 0xE8);                           // call log_dec
		LogData(a, 0xB3, " n=");                          // lea esi,[ebx+" n="]
		a.J32("log_str", 0xE8);                           // call log_str
		a.Raw(0x8B, 0x83); D32(a, GroupVa - logPopAt);    // mov eax,[ebx+count]
		a.Raw(0xB9, 0x01, 0x00, 0x00, 0x00);              // mov ecx,1
		a.J32("log_dec", 0xE8);                           // call log_dec
		a.Raw(0x83, 0xBB); D32(a, GroupVa - logPopAt); a.Raw(0x00);   // cmp dword ptr [ebx+count],0
		a.J32("log_eol", 0x0F, 0x84);                     // je log_eol
		LogData(a, 0xB3, " ended=");                      // lea esi,[ebx+" ended="]
		a.J32("log_str", 0xE8);                           // call log_str
		a.Raw(0x8B, 0x83); D32(a, GroupVa + 4 - logPopAt);   // mov eax,[ebx+ended]
		a.Raw(0x8B, 0x8B); D32(a, GroupVa - logPopAt);    // mov ecx,[ebx+count]
		a.J32("log_bits", 0xE8);                          // call log_bits
		LogData(a, 0xB3, " latch=");                      // lea esi,[ebx+" latch="]
		a.J32("log_str", 0xE8);                           // call log_str
		a.Raw(0x8B, 0x83); D32(a, GroupVa + 8 - logPopAt);   // mov eax,[ebx+latch]
		a.Raw(0x8B, 0x8B); D32(a, GroupVa - logPopAt);    // mov ecx,[ebx+count]
		a.J32("log_bits", 0xE8);                          // call log_bits
		a.Raw(0xB0, 0x20);                                // mov al,' '
		a.Raw(0xAA);                                      // stosb
		a.Raw(0xB0, 0x5B);                                // mov al,'['
		a.Raw(0xAA);                                      // stosb
		a.Raw(0xC7, 0x85); D32(a, LogIdx); D32(a, 0);     // mov dword ptr [ebp+LogIdx],0
		a.Mark("log_member");
		a.Raw(0x8B, 0x8D); D32(a, LogIdx);                // mov ecx,[ebp+LogIdx]
		a.Raw(0x3B, 0x8B); D32(a, GroupVa - logPopAt);    // cmp ecx,[ebx+count]
		a.J8(0x73, "log_members");                        // jae log_members
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "log_first");                          // jz log_first
		a.Raw(0xB0, 0x20);                                // mov al,' '
		a.Raw(0xAA);                                      // stosb
		a.Mark("log_first");
		a.Raw(0x8B, 0x84, 0x8B); D32(a, GroupVa + 0x34 - logPopAt);   // mov eax,[ebx+ecx*4+members]
		a.J32("log_fac", 0xE8);                           // call log_fac
		a.Raw(0xFF, 0x85); D32(a, LogIdx);                // inc dword ptr [ebp+LogIdx]
		a.J8(0xEB, "log_member");                         // jmp log_member
		a.Mark("log_members");
		a.Raw(0xB0, 0x5D);                                // mov al,']'
		a.Raw(0xAA);                                      // stosb
		a.Mark("log_eol");
		a.Raw(0x66, 0xB8, 0x0D, 0x0A);                    // mov ax,0A0Dh
		a.Raw(0x66, 0xAB);                                // stosw                   (CR LF)
		a.Raw(0x89, 0xBD); D32(a, LogLineEnd);            // mov [ebp+LogLineEnd],edi
		// path: the exe's folder + shared_turns.log
		a.Raw(0x68, 0x04, 0x01, 0x00, 0x00);              // push 104h               (MAX_PATH)
		a.Raw(0x8D, 0x85); D32(a, LogPath);               // lea eax,[ebp+LogPath]
		a.Raw(0x50);                                      // push eax
		a.Raw(0x6A, 0x00);                                // push 0                  (the exe)
		a.Raw(0xFF, 0x93); D32(a, GetModuleFileNameWIat - logPopAt);   // call [ebx+GetModuleFileNameW]
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J32("log_done", 0x0F, 0x84);                    // jz log_done
		a.Raw(0x3D, 0x04, 0x01, 0x00, 0x00);              // cmp eax,104h
		a.J32("log_done", 0x0F, 0x83);                    // jae log_done            (truncated)
		a.Raw(0x8D, 0x94, 0x45); D32(a, LogPath);         // lea edx,[ebp+eax*2+LogPath]   (end of the path)
		a.Raw(0x8D, 0x8D); D32(a, LogPath);               // lea ecx,[ebp+LogPath]
		a.Mark("log_bs");
		a.Raw(0x3B, 0xD1);                                // cmp edx,ecx
		a.J32("log_done", 0x0F, 0x86);                    // jbe log_done            (no backslash)
		a.Raw(0x83, 0xEA, 0x02);                          // sub edx,2
		a.Raw(0x66, 0x83, 0x3A, 0x5C);                    // cmp word ptr [edx],'\'
		a.J8(0x75, "log_bs");                             // jne log_bs
		a.Raw(0x8D, 0x7A, 0x02);                          // lea edi,[edx+2]
		LogData(a, 0xB3, "file");                         // lea esi,[ebx+L"shared_turns.log"]
		a.Raw(0xB9, 0x15, 0x00, 0x00, 0x00);              // mov ecx,21              (20 chars + NUL)
		a.Raw(0xF3, 0x66, 0xA5);                          // rep movsw
		// first line of this game launch: keep the previous log as .old, start this one with a header
		a.Raw(0x83, 0xBB); D32(a, LogOpenedVa - logPopAt); a.Raw(0x00);   // cmp dword ptr [ebx+opened],0
		a.J8(0x75, "log_open");                           // jne log_open
		a.Raw(0xC7, 0x83); D32(a, LogOpenedVa - logPopAt); D32(a, 1);   // mov dword ptr [ebx+opened],1
		a.Raw(0xC6, 0x85); D32(a, LogHdr); a.Raw(0x01);   // mov byte ptr [ebp+LogHdr],1
		a.Raw(0x8D, 0xB5); D32(a, LogPath);               // lea esi,[ebp+LogPath]
		a.Raw(0x8D, 0xBD); D32(a, LogOld);                // lea edi,[ebp+LogOld]
		a.Mark("log_copy");
		a.Raw(0x66, 0xAD);                                // lodsw
		a.Raw(0x66, 0xAB);                                // stosw
		a.Raw(0x66, 0x85, 0xC0);                          // test ax,ax
		a.J8(0x75, "log_copy");                           // jnz log_copy
		a.Raw(0x83, 0xEF, 0x02);                          // sub edi,2
		LogData(a, 0xB3, "old");                          // lea esi,[ebx+L".old"]
		a.Raw(0xB9, 0x05, 0x00, 0x00, 0x00);              // mov ecx,5
		a.Raw(0xF3, 0x66, 0xA5);                          // rep movsw
		a.Raw(0x6A, 0x01);                                // push 1                  (MOVEFILE_REPLACE_EXISTING)
		a.Raw(0x8D, 0x85); D32(a, LogOld);                // lea eax,[ebp+LogOld]
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8D, 0x85); D32(a, LogPath);               // lea eax,[ebp+LogPath]
		a.Raw(0x50);                                      // push eax
		a.Raw(0xFF, 0x93); D32(a, MoveFileExWIat - logPopAt);   // call [ebx+MoveFileExW]  (fails harmlessly if there is none)
		a.Mark("log_open");
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0x68, 0x80, 0x00, 0x00, 0x00);              // push 80h                (FILE_ATTRIBUTE_NORMAL)
		a.Raw(0x6A, 0x04);                                // push 4                  (OPEN_ALWAYS)
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0x6A, 0x03);                                // push 3                  (share read / write)
		a.Raw(0x6A, 0x04);                                // push 4                  (FILE_APPEND_DATA)
		a.Raw(0x8D, 0x85); D32(a, LogPath);               // lea eax,[ebp+LogPath]
		a.Raw(0x50);                                      // push eax
		a.Raw(0xFF, 0x93); D32(a, CreateFileWIat - logPopAt);   // call [ebx+CreateFileW]
		a.Raw(0x83, 0xF8, 0xFF);                          // cmp eax,-1
		a.J8(0x74, "log_done");                           // je log_done
		a.Raw(0x8B, 0xF0);                                // mov esi,eax             (handle)
		a.Raw(0x80, 0xBD); D32(a, LogHdr); a.Raw(0x00);   // cmp byte ptr [ebp+LogHdr],0
		a.J8(0x74, "log_write");                          // je log_write
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0x8D, 0x85); D32(a, LogWritten);            // lea eax,[ebp+LogWritten]
		a.Raw(0x50);                                      // push eax
		a.Raw(0x68); D32(a, LogHeader().Length);          // push header length
		LogData(a, 0x83, "header");                       // lea eax,[ebx+header]
		a.Raw(0x50);                                      // push eax
		a.Raw(0x56);                                      // push esi
		a.Raw(0xFF, 0x93); D32(a, WriteFileIat - logPopAt);   // call [ebx+WriteFile]
		a.Mark("log_write");
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0x8D, 0x85); D32(a, LogWritten);            // lea eax,[ebp+LogWritten]
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0x85); D32(a, LogLineEnd);            // mov eax,[ebp+LogLineEnd]
		a.Raw(0x2B, 0xC5);                                // sub eax,ebp             (line length)
		a.Raw(0x50);                                      // push eax
		a.Raw(0x55);                                      // push ebp                (the line)
		a.Raw(0x56);                                      // push esi
		a.Raw(0xFF, 0x93); D32(a, WriteFileIat - logPopAt);   // call [ebx+WriteFile]
		a.Raw(0x56);                                      // push esi
		a.Raw(0xFF, 0x93); D32(a, CloseHandleIat - logPopAt);   // call [ebx+CloseHandle]
		a.Mark("log_done");
		a.Raw(0x81, 0xC4); D32(a, LogFrame);              // add esp,LogFrame
		a.Raw(0x61);                                      // popad
		a.Raw(0x9D);                                      // popfd
		a.Raw(0xC2, 0x0C, 0x00);                          // ret 0Ch

		// log_dec: eax = number, ecx = minimum digits -> decimal at edi; changes eax, ecx, edx
		a.Mark("log_dec");
		a.Raw(0x56);                                      // push esi
		a.Raw(0x33, 0xF6);                                // xor esi,esi             (digits pushed)
		a.Mark("log_dec_div");
		a.Raw(0x33, 0xD2);                                // xor edx,edx
		a.Raw(0x51);                                      // push ecx
		a.Raw(0xB9, 0x0A, 0x00, 0x00, 0x00);              // mov ecx,10
		a.Raw(0xF7, 0xF1);                                // div ecx
		a.Raw(0x59);                                      // pop ecx
		a.Raw(0x80, 0xC2, 0x30);                          // add dl,'0'
		a.Raw(0x52);                                      // push edx
		a.Raw(0x46);                                      // inc esi
		a.Raw(0x49);                                      // dec ecx
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x75, "log_dec_div");                        // jnz log_dec_div
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x7F, "log_dec_div");                        // jg log_dec_div          (leading zeros)
		a.Mark("log_dec_out");
		a.Raw(0x58);                                      // pop eax
		a.Raw(0xAA);                                      // stosb
		a.Raw(0x4E);                                      // dec esi
		a.J8(0x75, "log_dec_out");                        // jnz log_dec_out
		a.Raw(0x5E);                                      // pop esi
		a.Raw(0xC3);                                      // ret
		// log_str: esi = NUL-terminated text -> copied to edi; changes eax, esi
		a.Mark("log_str");
		a.Raw(0xAC);                                      // lodsb
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x74, "log_str_end");                        // jz log_str_end
		a.Raw(0xAA);                                      // stosb
		a.J8(0xEB, "log_str");                            // jmp log_str
		a.Mark("log_str_end");
		a.Raw(0xC3);                                      // ret
		// log_fac: eax = faction (or 0) -> its key at edi, "-" for none, "(dead)"; at most 40 chars, non-ASCII as '?';
		// changes eax, ecx, edx
		a.Mark("log_fac");
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x75, "log_fac_have");                       // jnz log_fac_have
		a.Raw(0xB0, 0x2D);                                // mov al,'-'
		a.Raw(0xAA);                                      // stosb
		a.Raw(0xC3);                                      // ret
		a.Mark("log_fac_have");
		a.Raw(0x8B, 0x80, 0x1C, 0x05, 0x00, 0x00);        // mov eax,[eax+51Ch]      (name string; 0 = dead, FUN_105cb900)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x75, "log_fac_name");                       // jnz log_fac_name
		a.Raw(0x56);                                      // push esi
		LogData(a, 0xB3, "(dead)");                       // lea esi,[ebx+"(dead)"]
		a.J32("log_str", 0xE8);                           // call log_str
		a.Raw(0x5E);                                      // pop esi
		a.Raw(0xC3);                                      // ret
		a.Mark("log_fac_name");
		a.Raw(0x8B, 0x08);                                // mov ecx,[eax]           (length)
		a.Raw(0x8B, 0x50, 0x08);                          // mov edx,[eax+8]         (wchar_t*)
		a.Raw(0x85, 0xD2);                                // test edx,edx
		a.J8(0x74, "log_fac_end");                        // jz log_fac_end
		a.Raw(0x83, 0xF9, 0x28);                          // cmp ecx,40
		a.J8(0x76, "log_fac_len");                        // jbe log_fac_len
		a.Raw(0xB9, 0x28, 0x00, 0x00, 0x00);              // mov ecx,40
		a.Mark("log_fac_len");
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "log_fac_end");                        // jz log_fac_end
		a.Mark("log_fac_ch");
		a.Raw(0x66, 0x8B, 0x02);                          // mov ax,[edx]
		a.Raw(0x66, 0x83, 0xF8, 0x20);                    // cmp ax,20h
		a.J8(0x72, "log_fac_q");                          // jb log_fac_q
		a.Raw(0x66, 0x83, 0xF8, 0x7E);                    // cmp ax,7Eh
		a.J8(0x76, "log_fac_put");                        // jbe log_fac_put
		a.Mark("log_fac_q");
		a.Raw(0xB0, 0x3F);                                // mov al,'?'
		a.Mark("log_fac_put");
		a.Raw(0xAA);                                      // stosb
		a.Raw(0x83, 0xC2, 0x02);                          // add edx,2
		a.Raw(0x49);                                      // dec ecx
		a.J8(0x75, "log_fac_ch");                         // jnz log_fac_ch
		a.Mark("log_fac_end");
		a.Raw(0xC3);                                      // ret
		// log_bits: eax = mask, ecx = slots -> '0'/'1' per slot, slot 0 first; changes eax, ecx, edx
		a.Mark("log_bits");
		a.Raw(0x8B, 0xD0);                                // mov edx,eax
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "log_bits_end");                       // jz log_bits_end
		a.Mark("log_bit");
		a.Raw(0xB0, 0x30);                                // mov al,'0'
		a.Raw(0xD1, 0xEA);                                // shr edx,1
		a.Raw(0x14, 0x00);                                // adc al,0
		a.Raw(0xAA);                                      // stosb
		a.Raw(0x49);                                      // dec ecx
		a.J8(0x75, "log_bit");                            // jnz log_bit
		a.Mark("log_bits_end");
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static string LogHeader() {
		return "==== Shogun 2 Shared Turns log: game started (build: " + LogBuildTag + (Diagnostics ? ", DIAGNOSTICS BUILD" : "") +
			", turn mode: " + TurnMode + ") ====\r\n";
	}

	// the event texts in the DLL: the diagnostics build appends its own after LogEvents
	static IEnumerable<string> ActiveLogEvents() {
		foreach (var e in LogEvents) yield return e;
		if (Diagnostics) foreach (var e in DiagLogEvents) yield return e;
	}

	// Log's data, after all other code in the section; fills in the "lea reg,[ebx+item]" offsets
	static void EmitLogData(Asm a) {
		var at = new Dictionary<string, uint>();
		at["events"] = a.Here;
		foreach (var e in ActiveLogEvents()) { a.Bytes.AddRange(Encoding.ASCII.GetBytes(e)); a.Raw(0x00); }
		at["file"] = a.Here;
		a.Bytes.AddRange(Encoding.Unicode.GetBytes("shared_turns.log\0"));
		at["old"] = a.Here;
		a.Bytes.AddRange(Encoding.Unicode.GetBytes(".old\0"));
		at["header"] = a.Here;
		a.Bytes.AddRange(Encoding.ASCII.GetBytes(LogHeader()));
		foreach (var f in logDataFixes) {
			if (!at.ContainsKey(f.Value)) { at[f.Value] = a.Here; a.Bytes.AddRange(Encoding.ASCII.GetBytes(f.Value)); a.Raw(0x00); }
			SetImm32(a, f.Key, at[f.Value] - logPopAt);
		}
	}

	// the caller has pushed a2 and a1; Log keeps every register and the flags and pops its arguments
	static void CallLog(Asm a, uint log, int id) {
		a.Raw(0x6A, (byte)id);                            // push id
		a.Call(log);                                      // call Log
	}

	// ---- group turns: humans who are not at war play their turns together ------------------------------
	// The campaign has one current faction ([world+2Ch]); the picker FUN_106a5fd0 hands the turn to one faction at
	// a time and every simulation check (character orders FUN_106aa660, attacks FUN_106e4f60, end turn
	// FUN_106aa590, ...) compares the acting faction with it. So with several humans each waits for the others.
	// Group turn: when a human's turn starts, every later human in the list that is alive and not at war with any
	// member joins it. [world+2Ch] stays the first one (the lead), so the AI, the CAI and the phase machine still
	// see one current faction. The checks accept any member that hasn't ended; a member's End Turn only marks it;
	// once every member has ended, the lead's normal end turn runs. All of it is decided in the simulation
	// (command handlers, tick, picker), so every PC builds the same group. Group state in .data slack:
	const uint GroupVa = DataFloor;            // +00 count of member slots (0 = no group: vanilla)
	                                           // +04 ended: bit i = slot i ended its turn
	                                           // +08 latch: bit i = slot i asked to end early (per-member +155Fh)
	                                           // +0C mover owner (scratch for FUN_108ffb80)
	                                           // +10 played count, +14 played[8]: non-lead members of earlier groups
	                                           //     this round (the picker skips them)
	                                           // +34 members[8]: slot 0 = lead = [world+2Ch], then list order
	const uint GroupLastDword = GroupVa + 0x50;
	const int GroupDwords = 0x54 / 4;
	// the pathfinder set up per clan (fix 3), after the log's two dwords (GroupVa+54h, +58h):
	const uint PfFocusVa = GroupVa + 0x5C;     // the member the simulation set the pathfinder up for (0 = the engine's own)
	const uint PfCountVa = GroupVa + 0x60;     // set-ups for members this group turn (logged at TURN_END)
	const uint UiPfDepthVa = GroupVa + 0x64;   // nesting of the UI wrappers
	const uint UiPfActiveVa = GroupVa + 0x68;  // 1 while the UI has set the pathfinder up for the local member
	const uint UiPfSavedVa = GroupVa + 0x6C;   // +0 pf, +4 its kept faction [pf+1F4h], +8 its kept mode [pf+208h]
	const uint PfLastDword = GroupVa + 0x74;
	// GroupVa + 78h, + 80h: the resync key state until build 0.16; + 78h since build 0.23:
	const uint RetreatViewVa = GroupVa + 0x78;   // the member a siege retreat set [campaign+159Ch] to (RetreatView), until state 10
	const int PfDwords = 0x1C / 4;             // PfFocusVa .. PfLastDword
	const uint PfBuiltForVa = GroupVa + 0x7C;  // log only: the faction the pathfinder's region flags were last built for
	// the group in the save (milestone 4: SaveGroup, LoadGroup, GroupRestore):
	const uint SaveLoadedVa = GroupVa + 0x84;  // 1 once LoadingGame read a complete group from the save, until GroupTick uses it
	const uint SaveBufVa = GroupVa + 0x88;     // the values read: GroupVa's 21 dwords, factions as list position + 1
	const uint SaveLastDword = SaveBufVa + 0x50;
	const int SaveValues = 0x54 / 4;           // named numbers "s2st_a".."s2st_u" in the save's SCRIPT_VARIABLES record
	const int SaveVersion = 1;                 // saved in place of +0Ch (the mover-owner scratch)
	// attacks on an army that moved away (AttackRecord / AttackCheck): +0 next slot, then AttackSlots entries of 18h
	// bytes: attacker, target, turn, the target's position (3 dwords) when the attack was ordered
	const uint AttackTableVa = GroupVa + 0xE0;
	const int AttackSlots = 16;
	const int AttackDwords = 1 + AttackSlots * 6;
	const uint AttackLastDword = AttackTableVa + (AttackDwords - 1) * 4;
	const uint FactionTurnStart = 0x105FD090;  // thiscall(faction)
	const uint FactionTurnEnd = 0x105B2870;    // thiscall(faction)
	const uint FactionIsDead = 0x105CB900;     // thiscall(faction) -> al
	const uint FactionResumeOrder = 0x105B73D0;   // thiscall(faction) -> al: one of its characters' orders left from the turn moved on
	const uint OrderResume = 0x108D8F20;       // thiscall(order; 1, 0, 0) ret 0Ch: re-issue an interrupted order
	const uint LuaType = 0x10EA3A90;           // cdecl lua_type(L, index): 4 = string
	const uint AttackAllowed = 0x106E4F60;     // thiscall(campaign; faction) ret 4 -> al
	const uint FactionsAtWar = 0x105CB0F0;     // thiscall(faction; other) ret 4 -> al
	const uint CampaignEndTurn = 0x106A5DA0;   // thiscall(campaign; faction, flag) ret 8
	const uint CanEndTurn = 0x106E4F20;        // thiscall(campaign; faction) ret 4 -> al
	const uint TreasuryGoesNegative = 0x107EF460;   // thiscall(faction+90h) -> al
	const uint OwnerOf = 0x103E5960;           // thiscall(char+254h) -> owning faction
	const uint DisbandAllowed = 0x10698630;    // thiscall(char) -> al = the character may be disbanded now (NeqCurF inside)
	const uint EventInit = 0x10BA5980;         // thiscall(event)
	const uint EventDispatch = 0x10BE0350;     // cdecl(event*)
	const uint CharPosition = 0x106E5630;      // thiscall(char) -> eax = &its position (12 bytes; the settlement's or fleet's when inside one)
	const uint AttackPlan = 0x1085A820;        // thiscall(movement; &order context, target, 0, 0) ret 10h: plan an attack on a character
	const uint BattleStart = 0x106E9F60;       // thiscall(campaign; attacker, target, flag, 0, 0, 0, 0, 0) ret 20h: start a pending battle
	// the save format (ESF), as the Lua save_named_value / load_named_value bindings FUN_1060e5b0 / FUN_1060e800 use it.
	// A name object is +0 length, +4 length, +8 the text, +0Ch NameHash(text); the bindings free a heap copy of the
	// text afterwards, so the save format keeps no pointer to it.
	const uint NameHash = 0x1008FEE0;          // stdcall(char*) -> eax
	const uint EsfChildOpen = 0x10BA6370;      // thiscall(child; record, &name, 0) ret 0Ch: write a named child (18h bytes)
	const uint EsfPutType = 0x1013FBA0;        // thiscall(child; &uint32) ret 4: the value's type (1 = number)
	const uint EsfPutInt = 0x1013FAF0;         // thiscall(child; &int32) ret 4
	const uint EsfChildClose = 0x10BCD5C0;     // thiscall(child)
	const uint EsfHas = 0x10BD01F0;            // thiscall(record; &name) ret 4 -> al: it has a child of that name
	const uint EsfChildRead = 0x10BA5C00;      // thiscall(child; record, &name) ret 8: open that child for reading (44h bytes)
	const uint EsfGetType = 0x1013B390;        // thiscall(child; &uint32) ret 4
	const uint EsfGetInt = 0x1013B2C0;         // thiscall(child; &int32) ret 4
	const uint EsfChildEnd = 0x10BAE740;       // thiscall(child)
	const uint EventDestroy = 0x10BAE630;      // thiscall(event)
	const uint FactionAboutToEndTurnVt = 0x11608E1C;
	const uint IsEqual = 0x105870B0;           // cdecl(a, b) -> al = a == b; changes only eax
	const uint IsNotEqual = 0x105870C0;        // cdecl(a, b) -> al = a != b; changes only eax
	const uint MoverFactionIs = 0x105B4300;    // thiscall(faction; char) ret 4 -> al = char's faction == faction
	const uint CurrentOrProxy = 0x1070B490;    // thunk of FUN_1070b4a0(world)
	const uint CurrentOrProxyFn = 0x1070B4A0;  // thiscall(world) -> eax = current faction, or the rebels in a proxy turn
	const uint PfSetFaction = 0x10778490;      // thiscall(pf; faction, keep) ret 8: pathfinder set up for a faction
	const uint PfRestoreKept = 0x107FD150;     // thiscall(pf): rebuild the kept set-up ([pf+1F4h], [pf+1F8h], mode [pf+208h])
	const uint PfTurnFocus = 0x106FA800;       // thiscall(campaign): set up (and keep) for the current-or-proxy faction

	// r = runtime address of va (call $+5 / pop r / add r, va - popAt: no relocation)
	static void EmitGroupPtr(Asm a, int r, uint va) {
		a.Raw(0xE8, 0x00, 0x00, 0x00, 0x00);              // call $+5
		uint popAt = a.Here;
		a.Raw((byte)(0x58 + r));                          // pop r
		a.Raw(0x81, (byte)(0xC0 + r)); a.Bytes.AddRange(BitConverter.GetBytes(unchecked(va - popAt)));   // add r, va - popAt
	}

	static uint EmitGroupSlot(Asm a) {
		// ecx = faction -> eax = its member slot or -1 (also -1 without a group), edx = &group; changes eax, edx, flags
		uint at = a.Here;
		EmitGroupPtr(a, 2, GroupVa);                      // edx = &group
		a.Raw(0x8B, 0x02);                                // mov eax,[edx]           (count)
		a.Raw(0x48);                                      // dec eax
		a.J8(0x78, "done");                               // js done
		a.Mark("loop");
		a.Raw(0x39, 0x4C, 0x82, 0x34);                    // cmp [edx+eax*4+34h],ecx (members[i])
		a.J8(0x74, "done");                               // je done
		a.Raw(0x48);                                      // dec eax
		a.J8(0x79, "loop");                               // jns loop
		a.Mark("done");
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitGroupAllows(Asm a, uint groupSlot) {
		// cdecl(cur, f) -> eax = 0/1: may f act now. Vanilla "f == cur" unless f is a member of a running group whose
		// lead is cur and not every member has ended yet ("closing": the lead's own end turn runs); then
		// "f hasn't ended" (the lead too). Changes only eax and the flags, like FUN_105870b0.
		uint at = a.Here;
		a.Raw(0x51);                                      // push ecx
		a.Raw(0x52);                                      // push edx
		a.Raw(0x53);                                      // push ebx                (cur at +10h, f at +14h)
		a.Raw(0x8B, 0x4C, 0x24, 0x14);                    // mov ecx,[esp+14h]       (f)
		a.Call(groupSlot);
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x78, "vanilla");                            // js vanilla              (no group or not a member)
		a.Raw(0x8B, 0x4C, 0x24, 0x10);                    // mov ecx,[esp+10h]       (cur)
		a.Raw(0x3B, 0x4A, 0x34);                          // cmp ecx,[edx+34h]       (the lead; else a proxy turn: vanilla)
		a.J8(0x75, "vanilla");                            // jne vanilla
		a.Raw(0x8B, 0xD8);                                // mov ebx,eax             (slot)
		a.Raw(0x8B, 0x0A);                                // mov ecx,[edx]           (count)
		a.Raw(0x83, 0xC8, 0xFF);                          // or eax,-1
		a.Raw(0xD3, 0xE0);                                // shl eax,cl
		a.Raw(0xF7, 0xD0);                                // not eax                 (mask of all slots)
		a.Raw(0x8B, 0x4A, 0x04);                          // mov ecx,[edx+4]         (ended)
		a.Raw(0x3B, 0xC8);                                // cmp ecx,eax
		a.J8(0x74, "vanilla");                            // je vanilla              (closing)
		a.Raw(0x0F, 0xA3, 0xD9);                          // bt ecx,ebx
		a.Raw(0x0F, 0x93, 0xC0);                          // setnc al                (slot not ended)
		a.J8(0xEB, "out");                                // jmp out
		a.Mark("vanilla");
		a.Raw(0x8B, 0x44, 0x24, 0x10);                    // mov eax,[esp+10h]
		a.Raw(0x3B, 0x44, 0x24, 0x14);                    // cmp eax,[esp+14h]
		a.Raw(0x0F, 0x94, 0xC0);                          // sete al
		a.Mark("out");
		a.Raw(0x0F, 0xB6, 0xC0);                          // movzx eax,al
		a.Raw(0x5B);                                      // pop ebx
		a.Raw(0x5A);                                      // pop edx
		a.Raw(0x59);                                      // pop ecx
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitNeqCurF(Asm a, uint groupAllows) {
		// replaces FUN_105870c0(a = cur, b = f) "a != b": !GroupAllows(cur, f)
		uint at = a.Here;
		a.Raw(0xFF, 0x74, 0x24, 0x08);                    // push dword ptr [esp+8]  (f)
		a.Raw(0xFF, 0x74, 0x24, 0x08);                    // push dword ptr [esp+8]  (cur)
		a.Call(groupAllows);
		a.Raw(0x83, 0xC4, 0x08);                          // add esp,8
		a.Raw(0x83, 0xF0, 0x01);                          // xor eax,1
		a.Raw(0xC3);                                      // ret
		return at;
	}

	static uint EmitEqFCur(Asm a, uint groupAllows) {
		// replaces FUN_105870b0(a = f, b = cur) "a == b": GroupAllows(cur, f). (Sites passing (cur, f) call
		// GroupAllows directly.)
		uint at = a.Here;
		a.Raw(0xFF, 0x74, 0x24, 0x04);                    // push dword ptr [esp+4]  (f)
		a.Raw(0xFF, 0x74, 0x24, 0x0C);                    // push dword ptr [esp+0Ch] (cur)
		a.Call(groupAllows);
		a.Raw(0x83, 0xC4, 0x08);                          // add esp,8
		a.Raw(0xC3);                                      // ret
		return at;
	}

	static uint EmitMoverAllowed(Asm a, uint groupAllows) {
		// replaces FUN_105b4300(ecx = cur-or-proxy; char) ret 4 in FUN_106aa660 / FUN_106aa730 (may this mover act):
		// GroupAllows(cur, char's faction). Keeps edx, as FUN_105b4300 does.
		uint at = a.Here;
		a.Raw(0x51);                                      // push ecx                (cur)
		a.Raw(0x8B, 0x4C, 0x24, 0x08);                    // mov ecx,[esp+8]         (char)
		a.Raw(0x81, 0xC1, 0x54, 0x02, 0x00, 0x00);        // add ecx,254h
		a.Call(OwnerOf);                                  // eax = char's faction
		a.Raw(0x59);                                      // pop ecx
		a.Raw(0x50);                                      // push eax                (f)
		a.Raw(0x51);                                      // push ecx                (cur)
		a.Call(groupAllows);
		a.Raw(0x83, 0xC4, 0x08);                          // add esp,8
		a.Raw(0xC2, 0x04, 0x00);                          // ret 4
		return at;
	}

	static uint EmitActionAllowed(Asm a, uint groupAllows) {
		// FUN_106aa7e0 (CanSave and other "may this faction act" tests), replaces at 106AA89F
		// "mov eax,[esi+1498h] / cmp [eax+2Ch],edi / jne 106AA8BD" (anyFaction == 0 path).
		// entry: esi = campaign, edi = faction; eax, ecx, edx and the flags are dead (106AA8AA reloads eax)
		uint at = a.Here;
		a.Raw(0x8B, 0x86, 0x98, 0x14, 0x00, 0x00);        // mov eax,[esi+1498h]     (world)
		a.Raw(0x57);                                      // push edi                (f)
		a.Raw(0xFF, 0x70, 0x2C);                          // push dword ptr [eax+2Ch] (cur)
		a.Call(groupAllows);
		a.Raw(0x83, 0xC4, 0x08);                          // add esp,8
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x75, "ok");                                 // jnz ok
		a.Jmp(0x106AA8BD);                                // refused
		a.Mark("ok");
		a.Jmp(0x106AA8AA);                                // phase test
		a.Resolve();
		return at;
	}

	// ---- group turns: the pathfinder set up per clan (fix 3) ---------------------------------------------
	// [campaign+EA4h] is the pathfinder; FUN_10778490(pf; faction, keep) sets it up for one faction (that faction's
	// shroud, war state and region access) and with keep remembers it ([pf+1F4h] faction, [pf+208h] = 0), so the
	// engine's own temporary set-ups return to it (FUN_107fd150). Turn start / end set it up for the current faction
	// (FUN_106fa800), so in a group every path was searched with the lead's set-up: a member's armies found no path.
	// The simulation now sets it up for a non-lead member before that member's order runs (FUN_106aa660 passed) and
	// before each of its armies' movement steps, and goes back to the turn's set-up after every command record, after
	// the movement update and before the next tick's commands, identically on every PC. Only the set-up the mod made
	// itself is undone: if engine code (a battle) set up another one meanwhile, that one stays.

	static uint EmitPfRestore(Asm a) {
		// stdcall(campaign) ret 4, keeps every register and the flags: if the mod set the pathfinder up for a member and
		// it still is, back to the turn's set-up (FUN_106fa800, as at turn start); forget the member either way
		uint at = a.Here;
		a.Raw(0x9C);                                      // pushfd
		a.Raw(0x60);                                      // pushad                  (campaign at [esp+28h])
		EmitGroupPtr(a, 7, PfFocusVa);                    // edi = &pfFocus
		a.Raw(0x8B, 0x07);                                // mov eax,[edi]
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "out");                                // jz out                  (the engine's own set-up)
		a.Raw(0xC7, 0x07, 0x00, 0x00, 0x00, 0x00);        // mov dword ptr [edi],0
		a.Raw(0x8B, 0x74, 0x24, 0x28);                    // mov esi,[esp+28h]       (campaign)
		a.Raw(0x85, 0xF6);                                // test esi,esi
		a.J8(0x74, "out");                                // jz out
		a.Raw(0x8B, 0x8E, 0xA4, 0x0E, 0x00, 0x00);        // mov ecx,[esi+0EA4h]     (pathfinder)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "out");                                // jz out
		a.Raw(0x39, 0x81, 0xF4, 0x01, 0x00, 0x00);        // cmp [ecx+1F4h],eax      (still kept for that member?)
		a.J8(0x75, "out");                                // jne out                 (engine code set up another one)
		a.Raw(0x83, 0xB9, 0x08, 0x02, 0x00, 0x00, 0x00);  // cmp dword ptr [ecx+208h],0 (faction mode)
		a.J8(0x75, "out");                                // jne out
		a.Raw(0x8B, 0xCE);                                // mov ecx,esi
		a.Call(PfTurnFocus);                              // FUN_106fa800(campaign)
		a.Mark("out");
		a.Raw(0x61);                                      // popad
		a.Raw(0x9D);                                      // popfd
		a.Raw(0xC2, 0x04, 0x00);                          // ret 4
		a.Resolve();
		return at;
	}

	static uint EmitPfFocusFor(Asm a, uint groupSlot, uint pfRestore) {
		// stdcall(campaign, f) ret 8, keeps every register and the flags: f is about to act or move. While a group plays
		// (the lead is current) and no battle is pending: a non-lead member -> set the pathfinder up for f (faction mode
		// with keep, what vanilla gives the current human), unless it already is; the lead or anyone else -> PfRestore.
		// A pending battle (state not 0/10) sets up the pathfinder itself: then nothing changes.
		uint at = a.Here;
		a.Raw(0x9C);                                      // pushfd
		a.Raw(0x60);                                      // pushad                  (campaign at [esp+28h], f at [esp+2Ch])
		a.Raw(0x8B, 0x74, 0x24, 0x28);                    // mov esi,[esp+28h]       (campaign)
		a.Raw(0x8B, 0x6C, 0x24, 0x2C);                    // mov ebp,[esp+2Ch]       (f)
		a.Raw(0x85, 0xF6);                                // test esi,esi
		a.J32("out", 0x0F, 0x84);                         // jz out
		a.Raw(0x8B, 0xBE, 0xA4, 0x0E, 0x00, 0x00);        // mov edi,[esi+0EA4h]     (pathfinder)
		a.Raw(0x85, 0xFF);                                // test edi,edi
		a.J32("out", 0x0F, 0x84);                         // jz out
		a.Raw(0x8B, 0xCD);                                // mov ecx,ebp
		a.Call(groupSlot);                                // eax = f's slot or -1, edx = &group
		a.Raw(0x83, 0x3A, 0x00);                          // cmp dword ptr [edx],0
		a.J8(0x74, "restore");                            // je restore              (no group)
		a.Raw(0x8B, 0x8E, 0x98, 0x14, 0x00, 0x00);        // mov ecx,[esi+1498h]     (world)
		a.Raw(0x8B, 0x59, 0x2C);                          // mov ebx,[ecx+2Ch]
		a.Raw(0x3B, 0x5A, 0x34);                          // cmp ebx,[edx+34h]       (the lead is current)
		a.J8(0x75, "restore");                            // jne restore
		a.Raw(0x8B, 0x8E, 0xA4, 0x14, 0x00, 0x00);        // mov ecx,[esi+14A4h]     (pending battle)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "nobattle");                           // jz nobattle
		a.Raw(0x8B, 0x49, 0x50);                          // mov ecx,[ecx+50h]       (its state)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "nobattle");                           // jz nobattle
		a.Raw(0x83, 0xF9, 0x0A);                          // cmp ecx,0Ah
		a.J8(0x75, "out");                                // jne out                 (a battle is running)
		a.Mark("nobattle");
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x7E, "restore");                            // jle restore             (the lead, or not a member)
		EmitGroupPtr(a, 3, PfFocusVa);                    // ebx = &pfFocus
		a.Raw(0x89, 0x2B);                                // mov [ebx],ebp           (this set-up is the mod's)
		a.Raw(0x39, 0xAF, 0xF4, 0x01, 0x00, 0x00);        // cmp [edi+1F4h],ebp
		a.J8(0x75, "set");                                // jne set
		a.Raw(0x83, 0xBF, 0x08, 0x02, 0x00, 0x00, 0x00);  // cmp dword ptr [edi+208h],0
		a.J8(0x74, "out");                                // je out                  (already set up for f)
		a.Mark("set");
		a.Raw(0xFF, 0x43, 0x04);                          // inc dword ptr [ebx+4]   (pfCount)
		a.Raw(0x6A, 0x01);                                // push 1                  (keep: the engine's restores come back to f)
		a.Raw(0x55);                                      // push ebp                (f)
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi
		a.Call(PfSetFaction);                             // FUN_10778490(pf; f, 1)
		a.J8(0xEB, "out");                                // jmp out
		a.Mark("restore");
		a.Raw(0x56);                                      // push esi                (campaign)
		a.Call(pfRestore);
		a.Mark("out");
		a.Raw(0x61);                                      // popad
		a.Raw(0x9D);                                      // popfd
		a.Raw(0xC2, 0x08, 0x00);                          // ret 8
		a.Resolve();
		return at;
	}

	static uint EmitEqOwnerScratch(Asm a, uint eqFCur, uint pfFocusFor) {
		// replaces FUN_105870b0(owner, cur-or-proxy) in update_positions FUN_108ffb80 (108FFE3B), right before the mover's
		// step FUN_108fe740 (which searches paths again): remember the mover's owner for ScratchOwner below, set the
		// pathfinder up for it (PfFocusFor), then GroupAllows(cur, owner). Changes only eax.
		// entry: ebx = movement manager (FUN_108ffb80's this), ebp = mover, esi = cur-or-proxy
		uint at = a.Here;
		a.Raw(0x52);                                      // push edx
		EmitGroupPtr(a, 2, GroupVa + 0x0C);               // edx = &moverOwner
		a.Raw(0x8B, 0x44, 0x24, 0x08);                    // mov eax,[esp+8]         (owner)
		a.Raw(0x89, 0x02);                                // mov [edx],eax
		a.Raw(0x5A);                                      // pop edx
		a.Raw(0x50);                                      // push eax                (f)
		a.Raw(0x8B, 0x43, 0x18);                          // mov eax,[ebx+18h]
		a.Raw(0xFF, 0x70, 0x08);                          // push dword ptr [eax+8]  (campaign)
		a.Call(pfFocusFor);
		a.Jmp(eqFCur);
		return at;
	}

	static uint EmitScratchOwner(Asm a) {
		// replaces thunk 1070B490 (ecx = world) where update_positions resumes the current faction's other
		// interrupted orders after one of its movers finished (FUN_108d93b0(faction, mover)); only reached when the
		// 108FFE3B test passed, where vanilla's owner == current. Returns that mover's owner instead, so a member's
		// orders resume (taken before FUN_108fe740 ran: the mover may be gone by now).
		uint at = a.Here;
		a.Raw(0xE8, 0x00, 0x00, 0x00, 0x00);              // call $+5
		uint popAt = a.Here;
		a.Raw(0x58);                                      // pop eax
		a.Raw(0x8B, 0x80); a.Bytes.AddRange(BitConverter.GetBytes(unchecked(GroupVa + 0x0C - popAt)));   // mov eax,[eax+moverOwner]
		a.Raw(0xC3);                                      // ret
		return at;
	}

	static uint EmitLatchEq(Asm a, uint groupSlot, uint log) {
		// replaces FUN_105870b0(cur, f) in CCQ_END_TURN FUN_10886490 (1088655A): an end-turn request that couldn't be
		// granted yet sets the campaign+155Fh latch only for the current faction. A non-lead member gets its own
		// latch bit instead (the tick retries it) and 0 is returned; an ended member gets nothing. The lead keeps
		// +155Fh. Keeps ecx and edx.
		uint at = a.Here;
		a.Raw(0x51);                                      // push ecx
		a.Raw(0x52);                                      // push edx                (cur at +0Ch, f at +10h)
		a.Raw(0x8B, 0x4C, 0x24, 0x10);                    // mov ecx,[esp+10h]       (f)
		a.Call(groupSlot);
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x78, "vanilla");                            // js vanilla
		a.Raw(0x8B, 0x4C, 0x24, 0x0C);                    // mov ecx,[esp+0Ch]       (cur)
		a.Raw(0x3B, 0x4A, 0x34);                          // cmp ecx,[edx+34h]
		a.J8(0x75, "vanilla");                            // jne vanilla
		a.Raw(0x0F, 0xA3, 0x42, 0x04);                    // bt [edx+4],eax          (already ended, or closing)
		a.J8(0x72, "zero");                               // jc zero
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "vanilla");                            // je vanilla              (the lead: +155Fh)
		a.Raw(0x0F, 0xAB, 0x42, 0x08);                    // bts [edx+8],eax         (latch |= bit)
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0xFF, 0x74, 0x24, 0x14);                    // push dword ptr [esp+14h] (f)
		CallLog(a, log, LogLatch);
		a.Mark("zero");
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.J8(0xEB, "out");                                // jmp out
		a.Mark("vanilla");
		a.Raw(0x8B, 0x44, 0x24, 0x0C);                    // mov eax,[esp+0Ch]
		a.Raw(0x3B, 0x44, 0x24, 0x10);                    // cmp eax,[esp+10h]
		a.Raw(0x0F, 0x94, 0xC0);                          // sete al
		a.Raw(0x0F, 0xB6, 0xC0);                          // movzx eax,al
		a.Mark("out");
		a.Raw(0x5A);                                      // pop edx
		a.Raw(0x59);                                      // pop ecx
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitZeroGroup(Asm a) {
		// clears the whole group state, the pathfinder block, SaveLoadedVa, the attack table and the held dilemmas' count
		// (they would outlive a campaign in the same process; a held node belonged to the old campaign and is left), not
		// the log's dwords between them; keeps every register. The load constructor FUN_106463e0 runs it (10646DCA)
		// before it reads the save (LoadGroup at 106559A7).
		uint at = a.Here;
		a.Raw(0x57);                                      // push edi
		a.Raw(0x51);                                      // push ecx
		a.Raw(0x50);                                      // push eax
		EmitGroupPtr(a, 7, GroupVa);                      // edi = &group
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Raw(0xB9); a.Bytes.AddRange(BitConverter.GetBytes(GroupDwords));   // mov ecx,GroupDwords
		a.Raw(0xF3, 0xAB);                                // rep stosd
		a.Raw(0x83, 0xC7, (byte)(PfFocusVa - (GroupVa + GroupDwords * 4)));   // add edi,8 (skip the log's dwords)
		a.Raw(0xB9); a.Bytes.AddRange(BitConverter.GetBytes(PfDwords));   // mov ecx,PfDwords
		a.Raw(0xF3, 0xAB);                                // rep stosd
		EmitGroupPtr(a, 7, SaveLoadedVa);                 // edi = &saveLoaded
		a.Raw(0x89, 0x07);                                // mov [edi],eax
		EmitGroupPtr(a, 7, AttackTableVa);                // edi = &attackTable
		a.Raw(0xB9); a.Bytes.AddRange(BitConverter.GetBytes(AttackDwords));   // mov ecx,AttackDwords
		a.Raw(0xF3, 0xAB);                                // rep stosd
		EmitGroupPtr(a, 7, HeldVa);                       // edi = &held
		a.Raw(0x89, 0x07);                                // mov [edi],eax           (count)
		a.Raw(0x58);                                      // pop eax
		a.Raw(0x59);                                      // pop ecx
		a.Raw(0x5F);                                      // pop edi
		a.Raw(0xC3);                                      // ret
		return at;
	}

	static uint EmitGroupBuild(Asm a, uint log) {
		// thiscall(world), keeps ebx/esi/edi/ebp: builds the group for the current faction [world+2Ch] (the lead).
		// GroupStart (what the thunk at 10701DB0, "mov ecx,[ecx+2Ch] / jmp FUN_105fd090", called by the transition
		// FUN_1068a8d0 for the new current faction, now reaches) then runs the turn starts; after loading a save made
		// during a turn GroupTick calls it alone (the turn starts ran before the save).
		// Members: human, not removed (+7A8h), not skipped (+894h), not without a CAI step (+895h, a saved flag), no
		// revolution pending (+798h: it plays alone, so the vanilla proxy turn runs; a member's revolution starts in
		// its turn start in GroupStart, after the group was formed), alive, not in played[], not at war with any
		// member (hybrid mode only: the simultaneous build leaves the war test out); only factions after the lead
		// (earlier ones have played this round). Only a human lead without a proxy turn (+798h) forms a group; a lead
		// alone leaves count = 0.
		uint at = a.Here;
		a.Raw(0x53);                                      // push ebx
		a.Raw(0x56);                                      // push esi
		a.Raw(0x57);                                      // push edi
		a.Raw(0x55);                                      // push ebp
		a.Raw(0x8B, 0xE9);                                // mov ebp,ecx             (world)
		EmitGroupPtr(a, 3, GroupVa);                      // ebx = &group
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Raw(0x89, 0x43, 0x04);                          // mov [ebx+4],eax         (ended)
		a.Raw(0x89, 0x43, 0x08);                          // mov [ebx+8],eax         (latch)
		a.Raw(0x89, 0x43, (byte)(PfCountVa - GroupVa));   // mov [ebx+60h],eax       (pfCount)
		a.Raw(0x8B, 0x75, 0x2C);                          // mov esi,[ebp+2Ch]       (lead)
		a.Raw(0x89, 0x73, 0x34);                          // mov [ebx+34h],esi       (members[0])
		a.Raw(0xC7, 0x03, 0x01, 0x00, 0x00, 0x00);        // mov dword ptr [ebx],1
		a.Raw(0x80, 0xBE, 0xA0, 0x06, 0x00, 0x00, 0x00);  // cmp byte ptr [esi+6A0h],0 (human)
		a.J32("start", 0x0F, 0x84);                       // je start
		a.Raw(0x80, 0xBE, 0x98, 0x07, 0x00, 0x00, 0x00);  // cmp byte ptr [esi+798h],0 (proxy turn)
		a.J32("start", 0x0F, 0x85);                       // jne start
		a.Raw(0x8B, 0x7D, 0x44);                          // mov edi,[ebp+44h]       (list begin)
		a.Raw(0x8B, 0x45, 0x40);                          // mov eax,[ebp+40h]       (count)
		a.Raw(0x8D, 0x04, 0x87);                          // lea eax,[edi+eax*4]
		a.Raw(0x50);                                      // push eax                ([esp] = list end)
		a.Mark("findlead");
		a.Raw(0x3B, 0x3C, 0x24);                          // cmp edi,[esp]
		a.J32("scan_done", 0x0F, 0x83);                   // jae scan_done
		a.Raw(0x39, 0x37);                                // cmp [edi],esi
		a.Raw(0x8D, 0x7F, 0x04);                          // lea edi,[edi+4]         (keeps the flags)
		a.J8(0x75, "findlead");                           // jne findlead
		a.Mark("scan");                                   // edi = next entry after the lead
		a.Raw(0x3B, 0x3C, 0x24);                          // cmp edi,[esp]
		a.J32("scan_done", 0x0F, 0x83);                   // jae scan_done
		a.Raw(0x8B, 0x37);                                // mov esi,[edi]           (candidate)
		a.Raw(0x83, 0xC7, 0x04);                          // add edi,4
		a.Raw(0x83, 0x3B, 0x08);                          // cmp dword ptr [ebx],8
		a.J32("scan_done", 0x0F, 0x83);                   // jae scan_done           (full)
		a.Raw(0x80, 0xBE, 0xA0, 0x06, 0x00, 0x00, 0x00);  // cmp byte ptr [esi+6A0h],0 (human)
		a.J8(0x74, "scan");                               // je scan
		a.Raw(0x80, 0xBE, 0xA8, 0x07, 0x00, 0x00, 0x00);  // cmp byte ptr [esi+7A8h],0 (removed)
		a.J8(0x75, "scan");                               // jne scan
		a.Raw(0x80, 0xBE, 0x94, 0x08, 0x00, 0x00, 0x00);  // cmp byte ptr [esi+894h],0 (skipped in turn order)
		a.J8(0x75, "scan");                               // jne scan
		a.Raw(0x80, 0xBE, 0x95, 0x08, 0x00, 0x00, 0x00);  // cmp byte ptr [esi+895h],0 (no CAI step: auto-ended)
		a.J8(0x75, "scan");                               // jne scan
		a.Raw(0x80, 0xBE, 0x98, 0x07, 0x00, 0x00, 0x00);  // cmp byte ptr [esi+798h],0 (a revolution pending)
		a.J8(0x75, "scan");                               // jne scan
		a.Raw(0x8B, 0xCE);                                // mov ecx,esi
		a.Call(FactionIsDead);
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J32("scan", 0x0F, 0x85);                        // jne scan
		a.Raw(0x8B, 0x4B, 0x10);                          // mov ecx,[ebx+10h]       (played count)
		a.Mark("played");
		a.Raw(0x49);                                      // dec ecx
		a.J8(0x78, "notplayed");                          // js notplayed
		a.Raw(0x39, 0x74, 0x8B, 0x14);                    // cmp [ebx+ecx*4+14h],esi
		a.J32("scan", 0x0F, 0x84);                        // je scan                 (played this round already)
		a.J8(0xEB, "played");                             // jmp played
		a.Mark("notplayed");
		if (TurnMode != "simultaneous") {
			a.Raw(0x33, 0xED);                            // xor ebp,ebp             (member index; world no longer needed)
			a.Mark("war");
			a.Raw(0x3B, 0x2B);                            // cmp ebp,[ebx]
			a.J8(0x73, "add");                            // jae add
			a.Raw(0xFF, 0x74, 0xAB, 0x34);                // push dword ptr [ebx+ebp*4+34h] (member)
			a.Raw(0x8B, 0xCE);                            // mov ecx,esi
			a.Call(FactionsAtWar);
			a.Raw(0x84, 0xC0);                            // test al,al
			a.J32("scan", 0x0F, 0x85);                    // jne scan                (at war with a member)
			a.Raw(0x45);                                  // inc ebp
			a.J8(0xEB, "war");                            // jmp war
		}
		a.Mark("add");
		a.Raw(0x8B, 0x03);                                // mov eax,[ebx]
		a.Raw(0x89, 0x74, 0x83, 0x34);                    // mov [ebx+eax*4+34h],esi (members[count] = candidate)
		a.Raw(0xFF, 0x03);                                // inc dword ptr [ebx]
		a.J32("scan", 0xE9);                              // jmp scan
		a.Mark("scan_done");
		a.Raw(0x58);                                      // pop eax                 (list end)
		a.Mark("start");
		a.Raw(0x8B, 0x4B, 0x34);                          // mov ecx,[ebx+34h]       (lead)
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0x51);                                      // push ecx
		a.Raw(0x83, 0x3B, 0x02);                          // cmp dword ptr [ebx],2
		a.J8(0x73, "have");                               // jae have
		a.Raw(0xC7, 0x03, 0x00, 0x00, 0x00, 0x00);        // mov dword ptr [ebx],0   (alone: no group, vanilla)
		a.Raw(0x80, 0xB9, 0xA0, 0x06, 0x00, 0x00, 0x00);  // cmp byte ptr [ecx+6A0h],0 (log a human playing alone)
		a.J8(0x74, "nolog");                              // je nolog
		CallLog(a, log, LogSolo);
		a.J8(0xEB, "logged");                             // jmp logged
		a.Mark("nolog");
		a.Raw(0x83, 0xC4, 0x08);                          // add esp,8               (the log arguments)
		a.J8(0xEB, "logged");                             // jmp logged
		a.Mark("have");
		CallLog(a, log, LogStart);
		a.Mark("logged");
		EmitGroupPtr(a, 0, LogCloseWaitVa);               // eax = &closeWaitLogged
		a.Raw(0xC7, 0x00, 0x00, 0x00, 0x00, 0x00);        // mov dword ptr [eax],0
		a.Raw(0x5D);                                      // pop ebp
		a.Raw(0x5F);                                      // pop edi
		a.Raw(0x5E);                                      // pop esi
		a.Raw(0x5B);                                      // pop ebx
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitGroupStart(Asm a, uint groupBuild, uint log) {
		// thiscall(world): GroupBuild, then the faction turn start FUN_105fd090 (movement points, FactionTurnStart,
		// ...) for the lead and then every other member. A member's turn start may begin a revolution (+798h, per
		// force FUN_10871e60 -> FUN_105f7160): only the lead's proxy turn runs (FUN_1070b4a0), so that is logged and
		// GroupBuild leaves the member out of its next group.
		uint at = a.Here;
		a.Raw(0x53);                                      // push ebx
		a.Raw(0x57);                                      // push edi
		a.Call(groupBuild);
		EmitGroupPtr(a, 3, GroupVa);                      // ebx = &group
		a.Raw(0x8B, 0x4B, 0x34);                          // mov ecx,[ebx+34h]       (lead first, as vanilla)
		a.Call(FactionTurnStart);
		a.Raw(0xBF, 0x01, 0x00, 0x00, 0x00);              // mov edi,1
		a.Mark("starts");
		a.Raw(0x3B, 0x3B);                                // cmp edi,[ebx]
		a.J8(0x73, "done");                               // jae done
		a.Raw(0x8B, 0x4C, 0xBB, 0x34);                    // mov ecx,[ebx+edi*4+34h]
		a.Call(FactionTurnStart);
		a.Raw(0x8B, 0x4C, 0xBB, 0x34);                    // mov ecx,[ebx+edi*4+34h]
		a.Raw(0x80, 0xB9, 0x98, 0x07, 0x00, 0x00, 0x00);  // cmp byte ptr [ecx+798h],0
		a.J8(0x74, "norevolt");                           // je norevolt
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0x51);                                      // push ecx
		CallLog(a, log, LogRevolt);
		a.Mark("norevolt");
		a.Raw(0x47);                                      // inc edi
		a.J8(0xEB, "starts");                             // jmp starts
		a.Mark("done");
		a.Raw(0x5F);                                      // pop edi
		a.Raw(0x5B);                                      // pop ebx
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitGroupStartLoad(Asm a, uint groupStart, uint log) {
		// replaces "call FUN_105fd090" at 10704313: the tick runs the current faction's turn start once campaign+151Ch
		// is set. 151Ch is in the save (written by FUN_106f7740 at 106F7C78, read back by the load constructor
		// FUN_106463e0 at 10647CC2): the startpos has 1, so this is a new campaign's first turn; a save made during a
		// turn has 0 and goes through GroupTick's rebuild instead. Runs GroupStart; played[] is cleared.
		// entry: ecx = current faction, ebx = campaign; eax is dead (the call returns nothing)
		uint at = a.Here;
		a.Raw(0x6A, 0x00, 0x6A, 0x00);                    // push 0 / push 0
		CallLog(a, log, LogLoad);
		a.Raw(0x8B, 0x8B, 0x98, 0x14, 0x00, 0x00);        // mov ecx,[ebx+1498h]     (world)
		EmitGroupPtr(a, 0, GroupVa + 0x10);               // eax = &playedCount
		a.Raw(0xC7, 0x00, 0x00, 0x00, 0x00, 0x00);        // mov dword ptr [eax],0
		a.Jmp(groupStart);
		return at;
	}

	static uint EmitGroupTurnEnd(Asm a, uint dilemmaDiscard, uint log) {
		// replaces "call FUN_105b2870" (faction turn end, FactionTurnEnd; ecx = [world+2Ch]) at the start of the
		// picker FUN_106a5fd0: ends every member's turn, lead first, puts the others in played[] so the picker
		// skips them for the rest of the round, and dissolves the group. A dilemma still held (DilemmaHold) is dropped
		// first (none should be: the group can't end while a pending action is open, and GroupTick pushes a held one
		// as soon as nothing is).
		uint at = a.Here;
		a.Raw(0x53);                                      // push ebx
		a.Raw(0x56);                                      // push esi
		EmitGroupPtr(a, 3, GroupVa);                      // ebx = &group
		a.Raw(0x83, 0x3B, 0x00);                          // cmp dword ptr [ebx],0
		a.J8(0x75, "group");                              // jne group
		a.Raw(0x5E);                                      // pop esi
		a.Raw(0x5B);                                      // pop ebx
		a.Jmp(FactionTurnEnd);                            // no group: vanilla
		a.Mark("group");
		a.Call(dilemmaDiscard);
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0xFF, 0x73, (byte)(PfCountVa - GroupVa));   // push dword ptr [ebx+60h] (pfCount)
		CallLog(a, log, LogTurnEnd);
		a.Call(FactionTurnEnd);                           // the lead (ecx)
		a.Raw(0xBE, 0x01, 0x00, 0x00, 0x00);              // mov esi,1
		a.Mark("loop");
		a.Raw(0x3B, 0x33);                                // cmp esi,[ebx]
		a.J8(0x73, "done");                               // jae done
		a.Raw(0x8B, 0x4C, 0xB3, 0x34);                    // mov ecx,[ebx+esi*4+34h]
		a.Call(FactionTurnEnd);
		a.Raw(0x8B, 0x43, 0x10);                          // mov eax,[ebx+10h]       (played count)
		a.Raw(0x83, 0xF8, 0x08);                          // cmp eax,8
		a.J8(0x73, "next");                               // jae next
		a.Raw(0x8B, 0x4C, 0xB3, 0x34);                    // mov ecx,[ebx+esi*4+34h]
		a.Raw(0x89, 0x4C, 0x83, 0x14);                    // mov [ebx+eax*4+14h],ecx (played[count] = member)
		a.Raw(0xFF, 0x43, 0x10);                          // inc dword ptr [ebx+10h]
		a.Mark("next");
		a.Raw(0x46);                                      // inc esi
		a.J8(0xEB, "loop");                               // jmp loop
		a.Mark("done");
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Raw(0x89, 0x03);                                // mov [ebx],eax           (count)
		a.Raw(0x89, 0x43, 0x04);                          // mov [ebx+4],eax         (ended)
		a.Raw(0x89, 0x43, 0x08);                          // mov [ebx+8],eax         (latch)
		a.Raw(0x89, 0x43, (byte)(PfCountVa - GroupVa));   // mov [ebx+60h],eax       (pfCount)
		a.Raw(0x5E);                                      // pop esi
		a.Raw(0x5B);                                      // pop ebx
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitPickerSkip(Asm a, uint log) {
		// replaces "cmp byte [eax+894h],0 / je 106A604B" in the picker's next-faction loop (106A603B).
		// entry: eax = candidate, esi = &list[i], ecx = list end, edi = world, bl = 1 when the scan restarted from
		// the list start (the current faction died: new round); edx and the flags are dead (106A604B recomputes
		// cmp esi,ecx). Also skips the members of earlier groups this round.
		uint at = a.Here;
		a.Raw(0x80, 0xB8, 0x94, 0x08, 0x00, 0x00, 0x00);  // cmp byte ptr [eax+894h],0 (replaced instructions)
		a.J8(0x75, "skip");                               // jne skip
		a.Raw(0x84, 0xDB);                                // test bl,bl
		a.J8(0x75, "take");                               // jnz take                (new round: played[] is reset)
		a.Raw(0x51);                                      // push ecx
		EmitGroupPtr(a, 2, GroupVa);                      // edx = &group
		a.Raw(0x8B, 0x4A, 0x10);                          // mov ecx,[edx+10h]       (played count)
		a.Mark("loop");
		a.Raw(0x49);                                      // dec ecx
		a.J8(0x78, "notin");                              // js notin
		a.Raw(0x39, 0x44, 0x8A, 0x14);                    // cmp [edx+ecx*4+14h],eax
		a.J8(0x75, "loop");                               // jne loop
		a.Raw(0x59);                                      // pop ecx
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0x50);                                      // push eax
		CallLog(a, log, LogSkip);
		a.Mark("skip");
		a.Jmp(0x106A6044);                                // next candidate
		a.Mark("notin");
		a.Raw(0x59);                                      // pop ecx
		a.Mark("take");
		a.Jmp(0x106A604B);                                // this one plays next
		a.Resolve();
		return at;
	}

	static uint EmitNewRound(Asm a, uint log) {
		// replaces "xor esi,esi / cmp [edi+40h],esi" at 106A609E, the start of the picker's new-round block
		// (edi = world): played[] starts empty each round
		uint at = a.Here;
		a.Raw(0x6A, 0x00, 0x6A, 0x00);                    // push 0 / push 0
		CallLog(a, log, LogRound);
		EmitGroupPtr(a, 6, GroupVa + 0x10);               // esi = &playedCount
		a.Raw(0xC7, 0x06, 0x00, 0x00, 0x00, 0x00);        // mov dword ptr [esi],0
		a.Raw(0x33, 0xF6);                                // xor esi,esi             (replaced instructions)
		a.Raw(0x39, 0x77, 0x40);                          // cmp [edi+40h],esi
		a.Jmp(0x106A60A3);                                // jbe there uses these flags
		return at;
	}

	static uint EmitGroupEndTurn(Asm a, uint groupSlot, uint log) {
		// thiscall(campaign; f, flag) ret 8, replaces "call FUN_106a5da0" in CCQ_END_TURN (10886507, after
		// CanEndTurn(f) passed) and in the tick's +155Fh retry (1070420A). FUN_106a5da0 moves the GLOBAL phase
		// 1 -> 2 whatever f is, so in a group it may only run once, for the lead, after every member ended:
		// here a member's request only sets its ended bit (and fires FactionAboutToEndTurn for a non-lead member;
		// the lead's comes from that final FUN_106a5da0, run by the tick hook).
		uint at = a.Here;
		a.Raw(0x53);                                      // push ebx
		a.Raw(0x56);                                      // push esi
		a.Raw(0x57);                                      // push edi                (f at +10h, flag at +14h)
		a.Raw(0x8B, 0xF1);                                // mov esi,ecx             (campaign)
		a.Raw(0x8B, 0x7C, 0x24, 0x10);                    // mov edi,[esp+10h]       (f)
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi
		a.Call(groupSlot);
		a.Raw(0x8B, 0xDA);                                // mov ebx,edx             (&group)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J32("vanilla", 0x0F, 0x88);                     // js vanilla
		a.Raw(0x8B, 0x8E, 0x98, 0x14, 0x00, 0x00);        // mov ecx,[esi+1498h]     (world)
		a.Raw(0x83, 0x79, 0x50, 0x01);                    // cmp dword ptr [ecx+50h],1 (phase: playing)
		a.J32("vanilla", 0x0F, 0x85);                     // jne vanilla
		a.Raw(0x8B, 0x49, 0x2C);                          // mov ecx,[ecx+2Ch]
		a.Raw(0x3B, 0x4B, 0x34);                          // cmp ecx,[ebx+34h]       (current is the lead)
		a.J32("vanilla", 0x0F, 0x85);                     // jne vanilla
		a.Raw(0xFF, 0x74, 0x24, 0x14);                    // push dword ptr [esp+14h] (flag, for the log)
		a.Raw(0x57);                                      // push edi                (f)
		a.Raw(0x0F, 0xA3, 0x43, 0x04);                    // bt [ebx+4],eax
		a.J32("already", 0x0F, 0x82);                     // jc already
		// PendingBankruptcy deferral, the test of 106A5E32..106A5E89: FUN_106a5da0 fires the event and queues the
		// pending action itself and returns without ending; the player confirms and END_TURN comes again.
		// Every path from here calls Log once, which pops the two log arguments.
		a.Raw(0x80, 0x7C, 0x24, 0x1C, 0x00);              // cmp byte ptr [esp+1Ch],0 (flag)
		a.J8(0x75, "mark");                               // jne mark
		a.Raw(0x80, 0xBF, 0xA0, 0x06, 0x00, 0x00, 0x00);  // cmp byte ptr [edi+6A0h],0 (human)
		a.J8(0x74, "mark");                               // je mark
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8D, 0x8F, 0x90, 0x00, 0x00, 0x00);        // lea ecx,[edi+90h]
		a.Call(TreasuryGoesNegative);
		a.Raw(0x84, 0xC0);                                // test al,al
		a.Raw(0x58);                                      // pop eax
		a.J8(0x74, "mark");                               // je mark
		a.Raw(0x80, 0xBF, 0x98, 0x07, 0x00, 0x00, 0x00);  // cmp byte ptr [edi+798h],0 (FUN_105c6a60: proxy turn)
		a.J8(0x74, "defer");                              // je defer
		a.Raw(0x80, 0xBF, 0xA0, 0x07, 0x00, 0x00, 0x00);  // cmp byte ptr [edi+7A0h],0
		a.J8(0x74, "mark");                               // je mark
		a.Mark("defer");
		CallLog(a, log, LogEndBankrupt);
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0x57);                                      // push edi
		a.Raw(0x8B, 0xCE);                                // mov ecx,esi
		a.Call(CampaignEndTurn);
		a.J32("done", 0xE9);                              // jmp done
		a.Mark("already");
		CallLog(a, log, LogEndAlready);
		a.J32("done", 0xE9);                              // jmp done
		a.Mark("locked");
		CallLog(a, log, LogEndLocked);
		a.J32("done", 0xE9);                              // jmp done
		a.Mark("mark");
		// the end-turn lock vanilla checks before changing the phase (106A5F4B)
		a.Raw(0x8B, 0x8E, 0xE0, 0x14, 0x00, 0x00);        // mov ecx,[esi+14E0h]
		a.Raw(0x80, 0xB9, 0xFE, 0x00, 0x00, 0x00, 0x00);  // cmp byte ptr [ecx+0FEh],0
		a.J8(0x75, "locked");                             // jne locked
		a.Raw(0x0F, 0xAB, 0x43, 0x04);                    // bts [ebx+4],eax         (ended |= bit)
		CallLog(a, log, LogEndMarked);
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "done");                               // je done                 (the lead)
		// FactionAboutToEndTurn for f, as 106A5F20..106A5F46 (event object: +0 vtable, +10h faction)
		a.Raw(0x83, 0xEC, 0x20);                          // sub esp,20h
		a.Raw(0x8B, 0xCC);                                // mov ecx,esp
		a.Call(EventInit);
		a.Raw(0xE8, 0x00, 0x00, 0x00, 0x00);              // call $+5
		uint popAt = a.Here;
		a.Raw(0x58);                                      // pop eax
		a.Raw(0x05); a.Bytes.AddRange(BitConverter.GetBytes(unchecked(FactionAboutToEndTurnVt - popAt)));   // add eax, vtable - popAt
		a.Raw(0x89, 0x04, 0x24);                          // mov [esp],eax           (event vtable)
		a.Raw(0x89, 0x7C, 0x24, 0x10);                    // mov [esp+10h],edi       (faction)
		a.Raw(0x54);                                      // push esp
		a.Call(EventDispatch);
		a.Raw(0x83, 0xC4, 0x04);                          // add esp,4
		a.Raw(0x8B, 0xCC);                                // mov ecx,esp
		a.Call(EventDestroy);
		a.Raw(0x83, 0xC4, 0x20);                          // add esp,20h
		a.Mark("done");
		a.Raw(0x5F);                                      // pop edi
		a.Raw(0x5E);                                      // pop esi
		a.Raw(0x5B);                                      // pop ebx
		a.Raw(0xC2, 0x08, 0x00);                          // ret 8
		a.Mark("vanilla");
		a.Raw(0x80, 0xBF, 0xA0, 0x06, 0x00, 0x00, 0x00);  // cmp byte ptr [edi+6A0h],0 (log humans only)
		a.J8(0x74, "nolog");                              // je nolog
		a.Raw(0xFF, 0x74, 0x24, 0x14);                    // push dword ptr [esp+14h] (flag)
		a.Raw(0x57);                                      // push edi                (f)
		CallLog(a, log, LogEndVanilla);
		a.Mark("nolog");
		a.Raw(0x8B, 0xCE);                                // mov ecx,esi
		a.Raw(0x5F);                                      // pop edi
		a.Raw(0x5E);                                      // pop esi
		a.Raw(0x5B);                                      // pop ebx
		a.Jmp(CampaignEndTurn);
		a.Resolve();
		return at;
	}

	static uint EmitGroupTick(Asm a, uint groupEndTurn, uint groupBuild, uint groupRestore, uint dilemmaRelease, uint log) {
		// campaign tick FUN_10703ea0, replaces "cmp byte [ebx+155Fh],0 / je 10704216" at 107041CA (the +155Fh
		// retry; ebx = campaign). While a group plays (current = lead, phase 1):
		//   0. a held dilemma (DilemmaHold) is pushed once nothing is pending (DilemmaRelease, build 0.26);
		//   1. members handed to the AI (+6A0h cleared by CCQ_FACTION_SWITCH_HUMAN_TO_AI, FUN_108868f0 ->
		//      FUN_10600c20: a player who left, or the 8-player mod v1.11 giving a missing player's clan to the AI
		//      after a resume), without a CAI step (+895h) or removed (+7A8h) count as ended. Nobody would end such a
		//      member's part (the CAI only steps for the current faction), and an AI lead marked ended can't take
		//      its CAI turn now (CanEndTurn refuses it until the group closes), so it can't end the group early
		//      either (vanilla's auto-end at 10704344.. only looks at the current faction);
		//   2. latched members: retry CanEndTurn, then end them (GroupEndTurn with flag 1, as vanilla's retry);
		//   3. every member ended: the lead's real end turn FUN_106a5da0(lead, 1), retried each tick until
		//      CanEndTurn passes.
		// First the rebuild after a load: a save made during a turn (resyncs too: they reload on every PC) has
		// campaign+151Ch = 0, so the tick doesn't repeat the turn start (members[0] is 0 only between a campaign's
		// construction and its first group start). Every member's turn start ran before the save (GroupStart runs
		// them all before the transition's autosave FUN_106d5bc0), so only the group comes back: from the save
		// (GroupRestore: members, ended, latch, played[]), or for a save without it (an older build, the unmodded
		// game) rebuilt by GroupBuild, where who had ended must end again. In phase 2 or later (a resync after the
		// lead's end) everyone had.
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad
		EmitGroupPtr(a, 7, GroupVa);                      // edi = &group
		a.Raw(0x83, 0x7F, 0x34, 0x00);                    // cmp dword ptr [edi+34h],0 (members[0])
		a.J8(0x75, "built");                              // jne built
		a.Raw(0x80, 0xBB, 0x1C, 0x15, 0x00, 0x00, 0x00);  // cmp byte ptr [ebx+151Ch],0
		a.J8(0x75, "built");                              // jne built               (the turn start below: GroupStartLoad)
		a.Raw(0x8B, 0x8B, 0x98, 0x14, 0x00, 0x00);        // mov ecx,[ebx+1498h]     (world)
		a.Call(groupRestore);
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x75, "restored");                           // jne restored
		a.Raw(0x6A, 0x00, 0x6A, 0x00);                    // push 0 / push 0
		CallLog(a, log, LogLoadSave);
		a.Raw(0x8B, 0x8B, 0x98, 0x14, 0x00, 0x00);        // mov ecx,[ebx+1498h]     (world)
		a.Call(groupBuild);
		a.Mark("restored");
		a.Raw(0x8B, 0x83, 0x98, 0x14, 0x00, 0x00);        // mov eax,[ebx+1498h]
		a.Raw(0x83, 0x78, 0x50, 0x02);                    // cmp dword ptr [eax+50h],2 (phase)
		a.J8(0x72, "built");                              // jb built
		a.Raw(0x8B, 0x0F);                                // mov ecx,[edi]           (count)
		a.Raw(0xB8, 0x01, 0x00, 0x00, 0x00);              // mov eax,1
		a.Raw(0xD3, 0xE0);                                // shl eax,cl
		a.Raw(0x48);                                      // dec eax
		a.Raw(0x89, 0x47, 0x04);                          // mov [edi+4],eax         (ended = every slot)
		a.Mark("built");
		a.Raw(0x83, 0x3F, 0x00);                          // cmp dword ptr [edi],0
		a.J32("out", 0x0F, 0x84);                         // je out
		a.Raw(0x8B, 0x83, 0x98, 0x14, 0x00, 0x00);        // mov eax,[ebx+1498h]     (world)
		a.Raw(0x8B, 0x48, 0x2C);                          // mov ecx,[eax+2Ch]
		a.Raw(0x3B, 0x4F, 0x34);                          // cmp ecx,[edi+34h]
		a.J32("out", 0x0F, 0x85);                         // jne out
		a.Raw(0x83, 0x78, 0x50, 0x01);                    // cmp dword ptr [eax+50h],1
		a.J32("out", 0x0F, 0x85);                         // jne out
		a.Call(dilemmaRelease);
		a.Raw(0x33, 0xF6);                                // xor esi,esi
		a.Mark("drop");
		a.Raw(0x3B, 0x37);                                // cmp esi,[edi]
		a.J8(0x73, "latches");                            // jae latches
		a.Raw(0x8B, 0x44, 0xB7, 0x34);                    // mov eax,[edi+esi*4+34h]
		a.Raw(0x80, 0xB8, 0xA0, 0x06, 0x00, 0x00, 0x00);  // cmp byte ptr [eax+6A0h],0 (human)
		a.J8(0x74, "dropped");                            // je dropped
		a.Raw(0x80, 0xB8, 0x95, 0x08, 0x00, 0x00, 0x00);  // cmp byte ptr [eax+895h],0
		a.J8(0x75, "dropped");                            // jne dropped
		a.Raw(0x80, 0xB8, 0xA8, 0x07, 0x00, 0x00, 0x00);  // cmp byte ptr [eax+7A8h],0
		a.J8(0x74, "dropnext");                           // je dropnext
		a.Mark("dropped");
		a.Raw(0x0F, 0xAB, 0x77, 0x04);                    // bts [edi+4],esi
		a.J8(0x72, "dropnext");                           // jc dropnext             (already ended: no log line)
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0x50);                                      // push eax
		CallLog(a, log, LogDrop);
		a.Mark("dropnext");
		a.Raw(0x46);                                      // inc esi
		a.J8(0xEB, "drop");                               // jmp drop
		a.Mark("latches");
		a.Raw(0x33, 0xF6);                                // xor esi,esi
		a.Mark("latch");
		a.Raw(0x3B, 0x37);                                // cmp esi,[edi]
		a.J8(0x73, "closing");                            // jae closing
		a.Raw(0x0F, 0xA3, 0x77, 0x08);                    // bt [edi+8],esi
		a.J8(0x73, "latchnext");                          // jnc latchnext
		a.Raw(0x0F, 0xA3, 0x77, 0x04);                    // bt [edi+4],esi
		a.J8(0x72, "latchclear");                         // jc latchclear           (ended meanwhile)
		a.Raw(0x8B, 0x6C, 0xB7, 0x34);                    // mov ebp,[edi+esi*4+34h]
		a.Raw(0x55);                                      // push ebp
		a.Raw(0x8B, 0xCB);                                // mov ecx,ebx
		a.Call(CanEndTurn);
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x74, "latchnext");                          // je latchnext            (retry next tick)
		a.Raw(0x6A, 0x01);                                // push 1
		a.Raw(0x55);                                      // push ebp
		a.Raw(0x8B, 0xCB);                                // mov ecx,ebx
		a.Call(groupEndTurn);
		a.Mark("latchclear");
		a.Raw(0x0F, 0xB3, 0x77, 0x08);                    // btr [edi+8],esi
		a.Mark("latchnext");
		a.Raw(0x46);                                      // inc esi
		a.J8(0xEB, "latch");                              // jmp latch
		a.Mark("closing");
		a.Raw(0x8B, 0x0F);                                // mov ecx,[edi]           (count)
		a.Raw(0x83, 0xC8, 0xFF);                          // or eax,-1
		a.Raw(0xD3, 0xE0);                                // shl eax,cl
		a.Raw(0xF7, 0xD0);                                // not eax
		a.Raw(0x3B, 0x47, 0x04);                          // cmp eax,[edi+4]
		a.J8(0x75, "out");                                // jne out                 (someone still plays)
		a.Raw(0x8B, 0x83, 0x98, 0x14, 0x00, 0x00);        // mov eax,[ebx+1498h]
		a.Raw(0x83, 0x78, 0x50, 0x01);                    // cmp dword ptr [eax+50h],1
		a.J8(0x75, "out");                                // jne out
		a.Raw(0xFF, 0x77, 0x34);                          // push dword ptr [edi+34h] (lead)
		a.Raw(0x8B, 0xCB);                                // mov ecx,ebx
		a.Call(CanEndTurn);
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0xFF, 0x77, 0x34);                          // push dword ptr [edi+34h] (lead, for the log)
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x75, "close");                              // jne close
		EmitGroupPtr(a, 2, LogCloseWaitVa);               // edx = &closeWaitLogged
		a.Raw(0x83, 0x3A, 0x00);                          // cmp dword ptr [edx],0
		a.J8(0x75, "waitlogged");                         // jne waitlogged          (once per group)
		a.Raw(0xC7, 0x02, 0x01, 0x00, 0x00, 0x00);        // mov dword ptr [edx],1
		CallLog(a, log, LogCloseWait);
		a.J8(0xEB, "out");                                // jmp out
		a.Mark("waitlogged");
		a.Raw(0x83, 0xC4, 0x08);                          // add esp,8               (the log arguments)
		a.J8(0xEB, "out");                                // jmp out
		a.Mark("close");
		CallLog(a, log, LogClose);
		a.Raw(0x6A, 0x01);                                // push 1
		a.Raw(0xFF, 0x77, 0x34);                          // push dword ptr [edi+34h]
		a.Raw(0x8B, 0xCB);                                // mov ecx,ebx
		a.Call(CampaignEndTurn);
		a.Mark("out");
		a.Raw(0x61);                                      // popad
		a.Raw(0x80, 0xBB, 0x5F, 0x15, 0x00, 0x00, 0x00);  // cmp byte ptr [ebx+155Fh],0 (replaced instructions)
		a.J8(0x75, "latched");                            // jne latched
		a.Jmp(0x10704216);
		a.Mark("latched");
		a.Jmp(0x107041D3);
		a.Resolve();
		return at;
	}

	static uint EmitFactionAt(Asm a) {
		// eax = list position + 1 (0 = none), ebp = world -> eax = that faction of the list [world+44h] (count
		// [world+40h]), 0 for 0 or out of range; changes ecx and the flags
		uint at = a.Here;
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "out");                                // je out
		a.Raw(0x3B, 0x45, 0x40);                          // cmp eax,[ebp+40h]
		a.J8(0x77, "none");                               // ja none
		a.Raw(0x8B, 0x4D, 0x44);                          // mov ecx,[ebp+44h]
		a.Raw(0x8B, 0x44, 0x81, 0xFC);                    // mov eax,[ecx+eax*4-4]
		a.Raw(0xC3);                                      // ret
		a.Mark("none");
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Mark("out");
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	// esi = value index -> the name "s2st_" + ('a' + index) at [esp+text] and its name object at [esp+obj] (+0 and +4
	// the length 6, +8 the text, +0Ch NameHash); changes eax, ecx, edx
	static void EmitSaveName(Asm a, byte obj, byte text) {
		a.Raw(0xC7, 0x44, 0x24, text, 0x73, 0x32, 0x73, 0x74);   // mov dword ptr [esp+text],'s2st'
		a.Raw(0x8D, 0x46, 0x61);                          // lea eax,[esi+61h]       ('a' + index)
		a.Raw(0xC1, 0xE0, 0x08);                          // shl eax,8
		a.Raw(0xB0, 0x5F);                                // mov al,5Fh              ('_', the letter, two zero bytes)
		a.Raw(0x89, 0x44, 0x24, (byte)(text + 4));        // mov [esp+text+4],eax
		a.Raw(0xC7, 0x44, 0x24, obj, 0x06, 0x00, 0x00, 0x00);   // mov dword ptr [esp+obj],6
		a.Raw(0xC7, 0x44, 0x24, (byte)(obj + 4), 0x06, 0x00, 0x00, 0x00);   // mov dword ptr [esp+obj+4],6
		a.Raw(0x8D, 0x44, 0x24, text);                    // lea eax,[esp+text]
		a.Raw(0x89, 0x44, 0x24, (byte)(obj + 8));         // mov [esp+obj+8],eax
		a.Raw(0x50);                                      // push eax
		a.Call(NameHash);
		a.Raw(0x89, 0x44, 0x24, (byte)(obj + 0x0C));      // mov [esp+obj+0Ch],eax
	}

	static uint EmitSaveGroup(Asm a, uint log) {
		// cdecl(event*), replaces "call FUN_10be0350" (EventDispatch) at 1066CCDC in the campaign save FUN_1066b760
		// (only caller FUN_106f7740: every save, autosaves and resyncs too): SavingGame, payload +10h = the
		// SCRIPT_VARIABLES record (the Lua save_named_value store). After the scripts' values, GroupVa's 21 dwords
		// go in as named numbers "s2st_a".."s2st_u" (ESF int32): factions as list position + 1 (0 = none), +0Ch (the
		// mover-owner scratch) as SaveVersion. Children are found by name, so the scripts never see them.
		uint at = a.Here;
		a.Raw(0xFF, 0x74, 0x24, 0x04);                    // push dword ptr [esp+4]  (event)
		a.Call(EventDispatch);
		a.Raw(0x83, 0xC4, 0x04);                          // add esp,4
		a.Raw(0x60);                                      // pushad
		a.Raw(0x8B, 0x44, 0x24, 0x24);                    // mov eax,[esp+24h]       (event)
		a.Raw(0x8B, 0x78, 0x10);                          // mov edi,[eax+10h]       (the record)
		EmitGroupPtr(a, 0, UiGlobal);                     // eax = &ui
		a.Raw(0x8B, 0x00);                                // mov eax,[eax]
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J32("out", 0x0F, 0x84);                         // je out
		a.Raw(0x8B, 0x80, 0x98, 0x0A, 0x00, 0x00);        // mov eax,[eax+0A98h]     (model)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J32("out", 0x0F, 0x84);                         // je out
		a.Raw(0x8B, 0x40, 0x08);                          // mov eax,[eax+8]         (campaign)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J32("out", 0x0F, 0x84);                         // je out
		a.Raw(0x8B, 0xA8, 0x98, 0x14, 0x00, 0x00);        // mov ebp,[eax+1498h]     (world)
		a.Raw(0x85, 0xED);                                // test ebp,ebp
		a.J32("out", 0x0F, 0x84);                         // je out
		EmitGroupPtr(a, 3, GroupVa);                      // ebx = &group
		a.Raw(0x83, 0xEC, 0x40);                          // sub esp,40h  (name object +0, child +10h, text +30h, type +38h, value +3Ch)
		a.Raw(0x33, 0xF6);                                // xor esi,esi
		a.Mark("value");
		a.Raw(0x8B, 0x04, 0xB3);                          // mov eax,[ebx+esi*4]
		a.Raw(0x83, 0xFE, 0x03);                          // cmp esi,3
		a.J8(0x75, "notver");                             // jne notver
		a.Raw(0xB8); D32(a, SaveVersion);                 // mov eax,SaveVersion
		a.Mark("notver");
		a.Raw(0x83, 0xFE, 0x05);                          // cmp esi,5
		a.J8(0x72, "put");                                // jb put                  (not a faction)
		a.Raw(0x8B, 0x4D, 0x40);                          // mov ecx,[ebp+40h]       (count)
		a.Raw(0x8B, 0x55, 0x44);                          // mov edx,[ebp+44h]       (list)
		a.Mark("find");
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "found");                              // je found                (0 or not in the list: 0)
		a.Raw(0x39, 0x44, 0x8A, 0xFC);                    // cmp [edx+ecx*4-4],eax
		a.J8(0x74, "found");                              // je found
		a.Raw(0x49);                                      // dec ecx
		a.J8(0xEB, "find");                               // jmp find
		a.Mark("found");
		a.Raw(0x8B, 0xC1);                                // mov eax,ecx             (list position + 1)
		a.Mark("put");
		a.Raw(0x89, 0x44, 0x24, 0x3C);                    // mov [esp+3Ch],eax
		EmitSaveName(a, 0x00, 0x30);
		a.Raw(0x8B, 0xC4);                                // mov eax,esp             (&name)
		a.Raw(0x8D, 0x4C, 0x24, 0x10);                    // lea ecx,[esp+10h]       (child)
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0x50);                                      // push eax
		a.Raw(0x57);                                      // push edi
		a.Call(EsfChildOpen);
		a.Raw(0xC7, 0x44, 0x24, 0x38, 0x01, 0x00, 0x00, 0x00);   // mov dword ptr [esp+38h],1 (number)
		a.Raw(0x8D, 0x44, 0x24, 0x38);                    // lea eax,[esp+38h]
		a.Raw(0x8D, 0x4C, 0x24, 0x10);                    // lea ecx,[esp+10h]
		a.Raw(0x50);                                      // push eax
		a.Call(EsfPutType);
		a.Raw(0x8D, 0x44, 0x24, 0x3C);                    // lea eax,[esp+3Ch]
		a.Raw(0x8D, 0x4C, 0x24, 0x10);                    // lea ecx,[esp+10h]
		a.Raw(0x50);                                      // push eax
		a.Call(EsfPutInt);
		a.Raw(0x8D, 0x4C, 0x24, 0x10);                    // lea ecx,[esp+10h]
		a.Call(EsfChildClose);
		a.Raw(0x46);                                      // inc esi
		a.Raw(0x83, 0xFE, (byte)SaveValues);              // cmp esi,SaveValues
		a.J32("value", 0x0F, 0x82);                       // jb value
		a.Raw(0x83, 0xC4, 0x40);                          // add esp,40h
		a.Raw(0xFF, 0x33);                                // push dword ptr [ebx]    (count)
		a.Raw(0xFF, 0x73, 0x34);                          // push dword ptr [ebx+34h] (lead)
		CallLog(a, log, LogSaveGroup);
		a.Mark("out");
		a.Raw(0x61);                                      // popad
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitLoadGroup(Asm a) {
		// cdecl(event*), replaces "call FUN_10be0350" at 106559A7 in the campaign load FUN_10652870 (only caller the
		// load constructor FUN_106463e0, after its CampaignReset): LoadingGame, payload +10h = the SCRIPT_VARIABLES
		// record being read. After the scripts, reads SaveGroup's "s2st_a".."s2st_u" into SaveBufVa; SaveLoadedVa = 1
		// only when every one is there as a number and the version matches (a save from an older build or the
		// unmodded game has none). GroupTick's rebuild on the first tick uses them (GroupRestore).
		uint at = a.Here;
		a.Raw(0xFF, 0x74, 0x24, 0x04);                    // push dword ptr [esp+4]  (event)
		a.Call(EventDispatch);
		a.Raw(0x83, 0xC4, 0x04);                          // add esp,4
		a.Raw(0x60);                                      // pushad
		a.Raw(0x8B, 0x44, 0x24, 0x24);                    // mov eax,[esp+24h]       (event)
		a.Raw(0x8B, 0x78, 0x10);                          // mov edi,[eax+10h]       (the record)
		EmitGroupPtr(a, 3, SaveLoadedVa);                 // ebx = &saveLoaded (the values follow at +4)
		a.Raw(0xC7, 0x03, 0x00, 0x00, 0x00, 0x00);        // mov dword ptr [ebx],0
		a.Raw(0x83, 0xEC, 0x70);                          // sub esp,70h  (name object +0, child +10h, text +58h, type +60h, value +64h)
		a.Raw(0x33, 0xF6);                                // xor esi,esi
		a.Mark("value");
		EmitSaveName(a, 0x00, 0x58);
		a.Raw(0x8B, 0xC4);                                // mov eax,esp             (&name)
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi             (the record)
		a.Raw(0x50);                                      // push eax
		a.Call(EsfHas);
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J32("done", 0x0F, 0x84);                        // je done
		a.Raw(0x8B, 0xC4);                                // mov eax,esp
		a.Raw(0x8D, 0x4C, 0x24, 0x10);                    // lea ecx,[esp+10h]       (child)
		a.Raw(0x50);                                      // push eax                (&name)
		a.Raw(0x57);                                      // push edi                (the record)
		a.Call(EsfChildRead);
		a.Raw(0xC7, 0x44, 0x24, 0x60, 0xFF, 0xFF, 0xFF, 0xFF);   // mov dword ptr [esp+60h],-1
		a.Raw(0xC7, 0x44, 0x24, 0x64, 0x00, 0x00, 0x00, 0x00);   // mov dword ptr [esp+64h],0
		a.Raw(0x8D, 0x44, 0x24, 0x60);                    // lea eax,[esp+60h]
		a.Raw(0x8D, 0x4C, 0x24, 0x10);                    // lea ecx,[esp+10h]
		a.Raw(0x50);                                      // push eax
		a.Call(EsfGetType);
		a.Raw(0x83, 0x7C, 0x24, 0x60, 0x01);              // cmp dword ptr [esp+60h],1 (number)
		a.J8(0x75, "close");                              // jne close
		a.Raw(0x8D, 0x44, 0x24, 0x64);                    // lea eax,[esp+64h]
		a.Raw(0x8D, 0x4C, 0x24, 0x10);                    // lea ecx,[esp+10h]
		a.Raw(0x50);                                      // push eax
		a.Call(EsfGetInt);
		a.Mark("close");
		a.Raw(0x8D, 0x4C, 0x24, 0x10);                    // lea ecx,[esp+10h]
		a.Call(EsfChildEnd);
		a.Raw(0x83, 0x7C, 0x24, 0x60, 0x01);              // cmp dword ptr [esp+60h],1
		a.J8(0x75, "done");                               // jne done
		a.Raw(0x8B, 0x44, 0x24, 0x64);                    // mov eax,[esp+64h]
		a.Raw(0x89, 0x44, 0xB3, 0x04);                    // mov [ebx+esi*4+4],eax
		a.Raw(0x46);                                      // inc esi
		a.Raw(0x83, 0xFE, (byte)SaveValues);              // cmp esi,SaveValues
		a.J32("value", 0x0F, 0x82);                       // jb value
		a.Raw(0x83, 0x7B, 0x10, (byte)SaveVersion);       // cmp dword ptr [ebx+10h],SaveVersion (value 3)
		a.J8(0x75, "done");                               // jne done
		a.Raw(0xC7, 0x03, 0x01, 0x00, 0x00, 0x00);        // mov dword ptr [ebx],1
		a.Mark("done");
		a.Raw(0x83, 0xC4, 0x70);                          // add esp,70h
		a.Raw(0x61);                                      // popad
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitGroupRestore(Asm a, uint factionAt, uint log) {
		// thiscall(world) -> al = 1 when the group came back from the save (LoadGroup at this load), keeps
		// ebx/esi/edi/ebp. Only when the saved lead is the current faction [world+2Ch] (it is for every save:
		// GroupStart runs before the transition's autosave and members[0] stays the lead until the next group start)
		// and the counts fit; else al = 0 and GroupTick rebuilds the group with GroupBuild. Brings back the members,
		// who had ended or asked to end early, and played[] (the picker skips them for the rest of the round), with
		// no war test: members who went to war during the shared turn stay in it.
		uint at = a.Here;
		a.Raw(0x53);                                      // push ebx
		a.Raw(0x56);                                      // push esi
		a.Raw(0x57);                                      // push edi
		a.Raw(0x55);                                      // push ebp
		a.Raw(0x8B, 0xE9);                                // mov ebp,ecx             (world)
		EmitGroupPtr(a, 7, SaveLoadedVa);                 // edi = &saveLoaded (the values at +4)
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Raw(0x39, 0x07);                                // cmp [edi],eax
		a.J8(0x74, "no");                                 // je no
		a.Raw(0x89, 0x07);                                // mov [edi],eax           (used once)
		a.Raw(0x83, 0x7F, 0x04, 0x08);                    // cmp dword ptr [edi+4],8 (count)
		a.J8(0x77, "no");                                 // ja no
		a.Raw(0x83, 0x7F, 0x14, 0x08);                    // cmp dword ptr [edi+14h],8 (played count)
		a.J8(0x77, "no");                                 // ja no
		a.Raw(0x8B, 0x47, 0x38);                          // mov eax,[edi+38h]       (members[0])
		a.Call(factionAt);
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "no");                                 // je no
		a.Raw(0x3B, 0x45, 0x2C);                          // cmp eax,[ebp+2Ch]
		a.J8(0x75, "no");                                 // jne no
		EmitGroupPtr(a, 3, GroupVa);                      // ebx = &group
		a.Raw(0x33, 0xF6);                                // xor esi,esi
		a.Mark("copy");
		a.Raw(0x8B, 0x44, 0xB7, 0x04);                    // mov eax,[edi+esi*4+4]
		a.Raw(0x83, 0xFE, 0x03);                          // cmp esi,3
		a.J8(0x75, "notver");                             // jne notver
		a.Raw(0x33, 0xC0);                                // xor eax,eax             (+0Ch: the mover-owner scratch)
		a.Mark("notver");
		a.Raw(0x83, 0xFE, 0x05);                          // cmp esi,5
		a.J8(0x72, "put");                                // jb put                  (not a faction)
		a.Call(factionAt);
		a.Mark("put");
		a.Raw(0x89, 0x04, 0xB3);                          // mov [ebx+esi*4],eax
		a.Raw(0x46);                                      // inc esi
		a.Raw(0x83, 0xFE, (byte)SaveValues);              // cmp esi,SaveValues
		a.J8(0x72, "copy");                               // jb copy
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Raw(0x89, 0x43, (byte)(PfCountVa - GroupVa));   // mov [ebx+60h],eax       (pfCount, as GroupBuild)
		EmitGroupPtr(a, 2, LogCloseWaitVa);               // edx = &closeWaitLogged
		a.Raw(0x89, 0x02);                                // mov [edx],eax
		a.Raw(0xFF, 0x33);                                // push dword ptr [ebx]    (count)
		a.Raw(0xFF, 0x73, 0x34);                          // push dword ptr [ebx+34h] (lead)
		CallLog(a, log, LogLoadGroup);
		a.Raw(0xB0, 0x01);                                // mov al,1
		a.J8(0xEB, "out");                                // jmp out
		a.Mark("no");
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Mark("out");
		a.Raw(0x5D);                                      // pop ebp
		a.Raw(0x5F);                                      // pop edi
		a.Raw(0x5E);                                      // pop esi
		a.Raw(0x5B);                                      // pop ebx
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitAttackRecord(Asm a) {
		// replaces "call FUN_1085a820" (the attack planner, thiscall(movement; &order context, target, 0, 0) ret 10h) at
		// 10883846 in CCQ_CHARACTER_ATTACK FUN_10883780, after AttackAllowed passed; ebx = campaign. Notes in
		// AttackTableVa the attacker ([context], the mover the planner uses), the target, the turn and where the target
		// stands now (FUN_106e5630), for AttackCheck. An attacker's newer order replaces its entry; else the next slot.
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad                  (&context at +24h, target at +28h)
		a.Raw(0x8B, 0x44, 0x24, 0x24);                    // mov eax,[esp+24h]
		a.Raw(0x8B, 0x30);                                // mov esi,[eax]           (attacker)
		a.Raw(0x8B, 0x7C, 0x24, 0x28);                    // mov edi,[esp+28h]       (target)
		a.Raw(0x85, 0xF6);                                // test esi,esi
		a.J8(0x74, "out");                                // je out
		a.Raw(0x85, 0xFF);                                // test edi,edi
		a.J8(0x74, "out");                                // je out
		EmitGroupPtr(a, 2, AttackTableVa);                // edx = &attackTable
		a.Raw(0x33, 0xC9);                                // xor ecx,ecx
		a.Mark("find");
		a.Raw(0x8D, 0x04, 0x49);                          // lea eax,[ecx+ecx*2]
		a.Raw(0x8D, 0x44, 0xC2, 0x04);                    // lea eax,[edx+eax*8+4]   (entry ecx)
		a.Raw(0x39, 0x30);                                // cmp [eax],esi
		a.J8(0x74, "have");                               // je have                 (this attacker's earlier order)
		a.Raw(0x41);                                      // inc ecx
		a.Raw(0x83, 0xF9, (byte)AttackSlots);             // cmp ecx,AttackSlots
		a.J8(0x72, "find");                               // jb find
		a.Raw(0x8B, 0x0A);                                // mov ecx,[edx]           (next slot)
		a.Raw(0x8D, 0x41, 0x01);                          // lea eax,[ecx+1]
		a.Raw(0x83, 0xE0, (byte)(AttackSlots - 1));       // and eax,AttackSlots-1
		a.Raw(0x89, 0x02);                                // mov [edx],eax
		a.Raw(0x8D, 0x04, 0x49);                          // lea eax,[ecx+ecx*2]
		a.Raw(0x8D, 0x44, 0xC2, 0x04);                    // lea eax,[edx+eax*8+4]
		a.Mark("have");
		a.Raw(0x89, 0x30);                                // mov [eax],esi
		a.Raw(0x89, 0x78, 0x04);                          // mov [eax+4],edi
		a.Raw(0x8B, 0x8B, 0xA0, 0x14, 0x00, 0x00);        // mov ecx,[ebx+14A0h]     (turn counter object)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "turn");                               // jz turn
		a.Raw(0x8B, 0x49, 0x08);                          // mov ecx,[ecx+8]
		a.Mark("turn");
		a.Raw(0x89, 0x48, 0x08);                          // mov [eax+8],ecx
		a.Raw(0x8B, 0xE8);                                // mov ebp,eax             (entry)
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi
		a.Call(CharPosition);
		a.Raw(0x8B, 0x08);                                // mov ecx,[eax]
		a.Raw(0x89, 0x4D, 0x0C);                          // mov [ebp+0Ch],ecx
		a.Raw(0x8B, 0x48, 0x04);                          // mov ecx,[eax+4]
		a.Raw(0x89, 0x4D, 0x10);                          // mov [ebp+10h],ecx
		a.Raw(0x8B, 0x48, 0x08);                          // mov ecx,[eax+8]
		a.Raw(0x89, 0x4D, 0x14);                          // mov [ebp+14h],ecx
		a.Mark("out");
		a.Raw(0x61);                                      // popad
		a.Jmp(AttackPlan);
		a.Resolve();
		return at;
	}

	static uint EmitAttackCheck(Asm a, uint log) {
		// replaces "call FUN_106e9f60" (start a battle, thiscall(campaign; attacker, target, flag, 0, 0, 0, 0, 0)
		// ret 20h, result unused) at 108A7986 in FUN_108a7920, the attack order's last step (vtable 11621CDC slot
		// +1Ch), which runs when the attacker reaches the end of its path and starts the battle with the target wherever
		// it stands now. Vanilla needs no more: the target can't move during the attacker's turn. In a shared turn a
		// human target can (members at war), so: if AttackRecord noted this attacker and target in this same turn and
		// the target has moved since, no battle (the attacker stops there; its player can order the attack again).
		// Orders from an earlier turn (an attack over several turns) or from before a load have no entry: vanilla. The
		// entry is used once.
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad                  (attacker at +24h, target at +28h)
		a.Raw(0x8B, 0x74, 0x24, 0x24);                    // mov esi,[esp+24h]
		a.Raw(0x8B, 0x7C, 0x24, 0x28);                    // mov edi,[esp+28h]
		a.Raw(0x8B, 0xD9);                                // mov ebx,ecx             (campaign)
		EmitGroupPtr(a, 2, AttackTableVa + 4);            // edx = &entries
		a.Raw(0x33, 0xC9);                                // xor ecx,ecx
		a.Mark("find");
		a.Raw(0x8D, 0x04, 0x49);                          // lea eax,[ecx+ecx*2]
		a.Raw(0x8D, 0x2C, 0xC2);                          // lea ebp,[edx+eax*8]     (entry ecx)
		a.Raw(0x39, 0x75, 0x00);                          // cmp [ebp+0],esi
		a.J8(0x75, "next");                               // jne next
		a.Raw(0x39, 0x7D, 0x04);                          // cmp [ebp+4],edi
		a.J8(0x74, "found");                              // je found
		a.Mark("next");
		a.Raw(0x41);                                      // inc ecx
		a.Raw(0x83, 0xF9, (byte)AttackSlots);             // cmp ecx,AttackSlots
		a.J8(0x72, "find");                               // jb find
		a.J8(0xEB, "battle");                             // jmp battle              (no entry: vanilla)
		a.Mark("found");
		a.Raw(0xC7, 0x45, 0x00, 0x00, 0x00, 0x00, 0x00);  // mov dword ptr [ebp+0],0 (used once)
		a.Raw(0x8B, 0x83, 0xA0, 0x14, 0x00, 0x00);        // mov eax,[ebx+14A0h]     (turn counter object)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "turn");                               // jz turn
		a.Raw(0x8B, 0x40, 0x08);                          // mov eax,[eax+8]
		a.Mark("turn");
		a.Raw(0x3B, 0x45, 0x08);                          // cmp eax,[ebp+8]
		a.J8(0x75, "battle");                             // jne battle              (ordered in an earlier turn)
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi
		a.Call(CharPosition);
		a.Raw(0x8B, 0x08);                                // mov ecx,[eax]
		a.Raw(0x3B, 0x4D, 0x0C);                          // cmp ecx,[ebp+0Ch]
		a.J8(0x75, "moved");                              // jne moved
		a.Raw(0x8B, 0x48, 0x04);                          // mov ecx,[eax+4]
		a.Raw(0x3B, 0x4D, 0x10);                          // cmp ecx,[ebp+10h]
		a.J8(0x75, "moved");                              // jne moved
		a.Raw(0x8B, 0x48, 0x08);                          // mov ecx,[eax+8]
		a.Raw(0x3B, 0x4D, 0x14);                          // cmp ecx,[ebp+14h]
		a.J8(0x74, "battle");                             // je battle               (it stands where it stood)
		a.Mark("moved");
		a.Raw(0x8D, 0x8F, 0x54, 0x02, 0x00, 0x00);        // lea ecx,[edi+254h]
		a.Call(OwnerOf);
		a.Raw(0x50);                                      // push eax                (target's faction)
		a.Raw(0x8D, 0x8E, 0x54, 0x02, 0x00, 0x00);        // lea ecx,[esi+254h]
		a.Call(OwnerOf);
		a.Raw(0x50);                                      // push eax                (attacker's faction)
		CallLog(a, log, LogAttackMoved);
		a.Raw(0x61);                                      // popad
		a.Raw(0xC2, 0x20, 0x00);                          // ret 20h                 (no battle)
		a.Mark("battle");
		a.Raw(0x61);                                      // popad
		a.Jmp(BattleStart);
		a.Resolve();
		return at;
	}

	static uint EmitCampaignReset(Asm a, uint zeroGroup, byte baseModRm, byte value, uint resume, uint log, int logId) {
		// replaces "mov word ptr [reg+151Ch],value" (9 bytes) in a campaign constructor: clear the group, redo it
		uint at = a.Here;
		a.Raw(0x6A, 0x00, 0x6A, 0x00);                    // push 0 / push 0
		CallLog(a, log, logId);
		a.Call(zeroGroup);
		a.Raw(0x66, 0xC7, baseModRm, 0x1C, 0x15, 0x00, 0x00, value, 0x00);   // mov word ptr [edi/ebx+151Ch],value
		a.Jmp(resume);
		return at;
	}

	static uint EmitPfMoverAct(Asm a, uint pfFocusFor) {
		// replaces the success exit of FUN_106aa660 (106AA710 "pop ebx / pop edi / mov al,1 / pop esi / ret 4", 8 bytes):
		// the mover passed every test (not busy, no other mover's stop shown, its turn, no pending battle or action, MP
		// timer idle, FUN_106bc690), so the order of one of the 27 character commands runs now (all reach it through the
		// movement manager's wrappers): set the pathfinder up for the mover's owner first.
		// entry: esi = campaign, edi = mover ([edi+1Ch] = its character); [esp] = saved ebx, [esp+4] = saved edi,
		// [esp+8] = saved esi, [esp+0Ch] = return address, [esp+10h] = mover; ecx, edx and the flags are dead; eax is
		// kept (vanilla returns FUN_106bc690's eax with al = 1)
		uint at = a.Here;
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0x4F, 0x1C);                          // mov ecx,[edi+1Ch]       (character)
		a.Raw(0x81, 0xC1, 0x54, 0x02, 0x00, 0x00);        // add ecx,254h
		a.Call(OwnerOf);                                  // eax = its faction
		a.Raw(0x50);                                      // push eax                (f)
		a.Raw(0x56);                                      // push esi                (campaign)
		a.Call(pfFocusFor);
		a.Raw(0x58);                                      // pop eax
		a.Raw(0x5B);                                      // pop ebx                 (replaced instructions)
		a.Raw(0x5F);                                      // pop edi
		a.Raw(0xB0, 0x01);                                // mov al,1
		a.Raw(0x5E);                                      // pop esi
		a.Raw(0xC2, 0x04, 0x00);                          // ret 4
		return at;
	}

	static uint EmitPfFocusMover(Asm a, uint pfFocusFor) {
		// replaces "call FUN_107f94f0" at 10900082, where update_positions re-issues the move of the mover whose stop was
		// shown ([movement+94h]) through FUN_10903190 with the bypass flag (no FUN_106aa660): set the pathfinder up for
		// its owner first. entry: ecx = pathfinder, esi = that mover's character, ebx = movement manager; three
		// arguments pushed
		uint at = a.Here;
		a.Raw(0x50);                                      // push eax
		a.Raw(0x51);                                      // push ecx
		a.Raw(0x52);                                      // push edx
		a.Raw(0x8D, 0x8E, 0x54, 0x02, 0x00, 0x00);        // lea ecx,[esi+254h]
		a.Call(OwnerOf);                                  // eax = its faction
		a.Raw(0x50);                                      // push eax                (f)
		a.Raw(0x8B, 0x43, 0x18);                          // mov eax,[ebx+18h]
		a.Raw(0xFF, 0x70, 0x08);                          // push dword ptr [eax+8]  (campaign)
		a.Call(pfFocusFor);
		a.Raw(0x5A);                                      // pop edx
		a.Raw(0x59);                                      // pop ecx
		a.Raw(0x58);                                      // pop eax
		a.Jmp(0x107F94F0);
		return at;
	}

	static uint EmitPfMovesDone(Asm a, uint pfRestore) {
		// replaces "call FUN_107df8c0" (ecx = pathfinder) at the end of update_positions FUN_108ffb80 (10900137): back to
		// the turn's set-up first, so it runs as in vanilla. entry: ecx = pathfinder, ebx = movement manager
		uint at = a.Here;
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0x43, 0x18);                          // mov eax,[ebx+18h]
		a.Raw(0xFF, 0x70, 0x08);                          // push dword ptr [eax+8]  (campaign)
		a.Call(pfRestore);
		a.Raw(0x58);                                      // pop eax
		a.Jmp(0x107DF8C0);
		return at;
	}

	static uint EmitPfCommandDone(Asm a, uint pfRestore) {
		// replaces "call eax / add esp,8" at 108D2699 in the command executor FUN_108d2550 (thiscall(buffer; campaign)),
		// the call of each record's handler(reader, campaign): afterwards back to the turn's set-up.
		// entry: eax = handler, [esp] = reader, [esp+4] = campaign; after the add FUN_108d2550's campaign argument is at
		// [esp+3Ch] again; 108D269E reloads ebp and eax
		uint at = a.Here;
		a.Raw(0xFF, 0xD0);                                // call eax                (replaced instructions)
		a.Raw(0x83, 0xC4, 0x08);                          // add esp,8
		a.Raw(0xFF, 0x74, 0x24, 0x3C);                    // push dword ptr [esp+3Ch] (campaign)
		a.Call(pfRestore);
		a.Jmp(0x108D269E);
		return at;
	}

	static uint EmitPfCommands(Asm a, uint pfRestore) {
		// replaces "call FUN_108d2550" at 10703F27 in the campaign tick (ecx = command buffer, campaign pushed): back to
		// the turn's set-up before the tick's commands run, for anything the previous tick's loop left (a pending action
		// applied there)
		uint at = a.Here;
		a.Raw(0xFF, 0x74, 0x24, 0x04);                    // push dword ptr [esp+4]  (campaign)
		a.Call(pfRestore);
		a.Jmp(0x108D2550);
		return at;
	}

	static uint EmitUiPfEnter(Asm a, uint groupSlot) {
		// UI side: the order cursor FUN_1118c060 and the path preview search paths for the local faction's characters.
		// On a member's PC while its group plays, set the pathfinder up for the local faction around the hover and the
		// click order (UiPfWrap); UiPfLeave puts back exactly the kept set-up found here and rebuilds it with
		// FUN_107fd150, the engine's own restore (the vanilla UI does the same round trip in FUN_107da3c0). The lead's PC,
		// solo and AI turns change nothing. Only the outermost of nested wrappers switches.
		// No arguments; keeps every register and the flags.
		uint at = a.Here;
		a.Raw(0x9C);                                      // pushfd
		a.Raw(0x60);                                      // pushad
		a.Raw(0xE8, 0x00, 0x00, 0x00, 0x00);              // call $+5
		uint popAt = a.Here;
		a.Raw(0x5B);                                      // pop ebx
		a.Raw(0xFF, 0x83); D32(a, UiPfDepthVa - popAt);   // inc dword ptr [ebx+depth]
		a.Raw(0x83, 0xBB); D32(a, UiPfDepthVa - popAt); a.Raw(0x01);   // cmp dword ptr [ebx+depth],1
		a.J32("out", 0x0F, 0x85);                         // jne out                 (nested)
		a.Raw(0x8B, 0x83); D32(a, UiGlobal - popAt);      // mov eax,[ebx+ui]
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J32("out", 0x0F, 0x84);                         // jz out
		a.Raw(0x8B, 0x80, 0x98, 0x0A, 0x00, 0x00);        // mov eax,[eax+0A98h]     (model)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J32("out", 0x0F, 0x84);                         // jz out
		a.Raw(0x8B, 0x70, 0x08);                          // mov esi,[eax+8]         (campaign)
		a.Raw(0x85, 0xF6);                                // test esi,esi
		a.J32("out", 0x0F, 0x84);                         // jz out
		a.Raw(0x8B, 0xA8, 0xB0, 0x00, 0x00, 0x00);        // mov ebp,[eax+0B0h]      (local faction)
		a.Raw(0x8B, 0xBE, 0xA4, 0x0E, 0x00, 0x00);        // mov edi,[esi+0EA4h]     (pathfinder)
		a.Raw(0x85, 0xFF);                                // test edi,edi
		a.J32("out", 0x0F, 0x84);                         // jz out
		a.Raw(0x8B, 0xCD);                                // mov ecx,ebp
		a.Call(groupSlot);                                // eax = local's slot or -1, edx = &group
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J32("out", 0x0F, 0x8E);                         // jle out                 (not a member other than the lead)
		a.Raw(0x8B, 0x8E, 0x98, 0x14, 0x00, 0x00);        // mov ecx,[esi+1498h]     (world)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J32("out", 0x0F, 0x84);                         // jz out
		a.Raw(0x8B, 0x49, 0x2C);                          // mov ecx,[ecx+2Ch]
		a.Raw(0x3B, 0x4A, 0x34);                          // cmp ecx,[edx+34h]       (the lead is current)
		a.J32("out", 0x0F, 0x85);                         // jne out
		a.Raw(0x8B, 0x8E, 0xA4, 0x14, 0x00, 0x00);        // mov ecx,[esi+14A4h]     (pending battle)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "nobattle");                           // jz nobattle
		a.Raw(0x8B, 0x49, 0x50);                          // mov ecx,[ecx+50h]       (its state)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "nobattle");                           // jz nobattle
		a.Raw(0x83, 0xF9, 0x0A);                          // cmp ecx,0Ah
		a.J8(0x75, "out");                                // jne out                 (a battle is running: no orders)
		a.Mark("nobattle");
		a.Raw(0x39, 0xAF, 0xF4, 0x01, 0x00, 0x00);        // cmp [edi+1F4h],ebp
		a.J8(0x75, "set");                                // jne set
		a.Raw(0x83, 0xBF, 0x08, 0x02, 0x00, 0x00, 0x00);  // cmp dword ptr [edi+208h],0
		a.J8(0x74, "out");                                // je out                  (already set up for it)
		a.Mark("set");
		a.Raw(0x89, 0xBB); D32(a, UiPfSavedVa - popAt);   // mov [ebx+savedPf],edi
		a.Raw(0x8B, 0x87, 0xF4, 0x01, 0x00, 0x00);        // mov eax,[edi+1F4h]
		a.Raw(0x89, 0x83); D32(a, UiPfSavedVa + 4 - popAt);   // mov [ebx+savedFaction],eax
		a.Raw(0x8B, 0x87, 0x08, 0x02, 0x00, 0x00);        // mov eax,[edi+208h]
		a.Raw(0x89, 0x83); D32(a, UiPfSavedVa + 8 - popAt);   // mov [ebx+savedMode],eax
		a.Raw(0xC7, 0x83); D32(a, UiPfActiveVa - popAt); D32(a, 1);   // mov dword ptr [ebx+active],1
		a.Raw(0x6A, 0x01);                                // push 1                  (keep: the engine's restores come back to it)
		a.Raw(0x55);                                      // push ebp                (local faction)
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi
		a.Call(PfSetFaction);                             // FUN_10778490(pf; local, 1)
		a.Mark("out");
		a.Raw(0x61);                                      // popad
		a.Raw(0x9D);                                      // popfd
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitUiPfLeave(Asm a) {
		// the outermost wrapper's end: if UiPfEnter switched, put the kept faction and mode back and rebuild that set-up
		// (FUN_107fd150); no arguments, keeps every register and the flags
		uint at = a.Here;
		a.Raw(0x9C);                                      // pushfd
		a.Raw(0x60);                                      // pushad
		a.Raw(0xE8, 0x00, 0x00, 0x00, 0x00);              // call $+5
		uint popAt = a.Here;
		a.Raw(0x5B);                                      // pop ebx
		a.Raw(0x83, 0xBB); D32(a, UiPfDepthVa - popAt); a.Raw(0x01);   // cmp dword ptr [ebx+depth],1
		a.J8(0x75, "dec");                                // jne dec                 (nested)
		a.Raw(0x83, 0xBB); D32(a, UiPfActiveVa - popAt); a.Raw(0x00);  // cmp dword ptr [ebx+active],0
		a.J8(0x74, "dec");                                // je dec
		a.Raw(0xC7, 0x83); D32(a, UiPfActiveVa - popAt); D32(a, 0);    // mov dword ptr [ebx+active],0
		a.Raw(0x8B, 0x8B); D32(a, UiPfSavedVa - popAt);   // mov ecx,[ebx+savedPf]
		a.Raw(0x8B, 0x83); D32(a, UiPfSavedVa + 4 - popAt);   // mov eax,[ebx+savedFaction]
		a.Raw(0x89, 0x81, 0xF4, 0x01, 0x00, 0x00);        // mov [ecx+1F4h],eax
		a.Raw(0x8B, 0x83); D32(a, UiPfSavedVa + 8 - popAt);   // mov eax,[ebx+savedMode]
		a.Raw(0x89, 0x81, 0x08, 0x02, 0x00, 0x00);        // mov [ecx+208h],eax
		a.Call(PfRestoreKept);                            // FUN_107fd150(pf)
		a.Mark("dec");
		a.Raw(0x83, 0xBB); D32(a, UiPfDepthVa - popAt); a.Raw(0x00);   // cmp dword ptr [ebx+depth],0
		a.J8(0x74, "out");                                // je out                  (cleared by a campaign reset)
		a.Raw(0xFF, 0x8B); D32(a, UiPfDepthVa - popAt);   // dec dword ptr [ebx+depth]
		a.Mark("out");
		a.Raw(0x61);                                      // popad
		a.Raw(0x9D);                                      // popfd
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitUiPfWrap(Asm a, uint target, int args, uint enter, uint leave) {
		// replaces "call target" (thiscall(ui; args dwords) ret 4*args) at its call sites: UiPfEnter, the target with
		// the same ecx and arguments, UiPfLeave (keeps the result in eax)
		uint at = a.Here;
		a.Call(enter);
		for (int i = 0; i < args; i++)
			a.Raw(0xFF, 0x74, 0x24, (byte)(4 * args));    // push dword ptr [esp+4*args] (the arguments, last first)
		a.Call(target);
		a.Call(leave);
		a.Raw(0xC2, (byte)(4 * args), 0x00);              // ret 4*args
		return at;
	}

	static uint EmitUiPfRecruitPanel(Asm a, uint enter, uint leave) {
		// FUN_112517a0 (thiscall(panel; 1 dword) ret 4; a vtable method, slot at 11729A68: the recruitment panel's
		// refresh) asks its provider [this+14h] (vt+0..+1Ch) for the recruitable units and the queue, then fills the cards
		// (FUN_112478a0 -> FUN_112441e0 -> FUN_11248200: reason [card+74h] = info+30h, active = info+18h == 0; reason 8 of
		// the table FUN_11241150 is `no_path_available`). Those path tests ran with the lead's kept set-up on a member's
		// PC, so its cards said the units couldn't reach a general outside the settlement (the turn start, fix 5, places
		// them correctly). The whole refresh now runs between UiPfEnter and UiPfLeave. Its first instruction is relocated
		// (mov eax,[11AE5974]), so 112517A5, right after it, jumps here and the rest runs as a sub-call.
		// entry: ecx = panel, eax = [11AE5974], [esp] = return address, [esp+4] = the argument; flags dead (sub esp
		// follows)
		uint body = a.Here;
		a.Raw(0x83, 0xEC, 0x4C);                          // sub esp,4Ch             (replaced)
		a.Raw(0x53);                                      // push ebx                (replaced)
		a.Raw(0x55);                                      // push ebp                (replaced)
		a.Raw(0x8B, 0xE9);                                // mov ebp,ecx             (replaced)
		a.Raw(0x56);                                      // push esi                (replaced)
		a.Jmp(0x112517AD);                                // the rest of FUN_112517a0 (its ret 4 comes back below)
		uint at = a.Here;
		a.Call(enter);                                    // keeps every register and the flags
		a.Raw(0xFF, 0x74, 0x24, 0x04);                    // push dword ptr [esp+4]  (the argument again)
		a.Call(body);
		a.Call(leave);                                    // keeps eax
		a.Raw(0xC2, 0x04, 0x00);                          // ret 4
		return at;
	}

	static uint EmitMoveLog(Asm a, uint groupAllows, uint log) {
		// replaces "call FUN_10903190" in CCQ_CHARACTER_LOCOMOTE_TO FUN_10883d30 (10883DD0), same contract
		// (thiscall(movement manager; order, destination, 0, 0) ret 10h): runs the order, then for a human owner logs
		// MOVE accepted (with the faction the pathfinder is kept for) or refused with the tests of FUN_106aa660 that
		// fail now (1 busy FUN_106d1d70, 2 another mover's stop shown, 4 not its turn (GroupAllows, as MoverAllowed),
		// 8 pending battle, 16 pending action, 32 MP timer FUN_105b4160, 64 FUN_106bc690; 0 = the gate passed, so no
		// path or the order failed after it). The mover is [order+18h], else [order] (what FUN_10903190 hands
		// FUN_106aa660), taken before the call. Only reads state: the simulation is unchanged.
		// entry: ecx = movement manager ([campaign+149Ch]); the handler reads only its own stack afterwards
		uint at = a.Here;
		a.Raw(0x53);                                      // push ebx
		a.Raw(0x56);                                      // push esi
		a.Raw(0x57);                                      // push edi
		a.Raw(0x55);                                      // push ebp                (the arguments at [esp+14h])
		a.Raw(0x8B, 0xE9);                                // mov ebp,ecx             (movement manager)
		a.Raw(0x8B, 0x7C, 0x24, 0x14);                    // mov edi,[esp+14h]       (order)
		a.Raw(0x8B, 0x77, 0x18);                          // mov esi,[edi+18h]
		a.Raw(0x85, 0xF6);                                // test esi,esi
		a.J8(0x75, "have");                               // jnz have
		a.Raw(0x8B, 0x37);                                // mov esi,[edi]
		a.Mark("have");                                   // esi = mover
		a.Raw(0x8B, 0x4E, 0x1C);                          // mov ecx,[esi+1Ch]       (character)
		a.Raw(0x81, 0xC1, 0x54, 0x02, 0x00, 0x00);        // add ecx,254h
		a.Call(OwnerOf);
		a.Raw(0x8B, 0xF8);                                // mov edi,eax             (owner)
		for (int i = 0; i < 4; i++)
			a.Raw(0xFF, 0x74, 0x24, 0x20);                // push dword ptr [esp+20h] (the four arguments)
		a.Raw(0x8B, 0xCD);                                // mov ecx,ebp
		a.Call(0x10903190);
		a.Raw(0x50);                                      // push eax                (the result)
		a.Raw(0x80, 0xBF, 0xA0, 0x06, 0x00, 0x00, 0x00);  // cmp byte ptr [edi+6A0h],0 (human)
		a.J32("done", 0x0F, 0x84);                        // je done
		a.Raw(0x8B, 0x4D, 0x18);                          // mov ecx,[ebp+18h]
		a.Raw(0x8B, 0x59, 0x08);                          // mov ebx,[ecx+8]         (campaign)
		a.Raw(0x80, 0x3C, 0x24, 0x00);                    // cmp byte ptr [esp],0
		a.J8(0x74, "refused");                            // je refused
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Raw(0x8B, 0x8B, 0xA4, 0x0E, 0x00, 0x00);        // mov ecx,[ebx+0EA4h]     (pathfinder)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "kept");                               // jz kept
		a.Raw(0x8B, 0x81, 0xF4, 0x01, 0x00, 0x00);        // mov eax,[ecx+1F4h]      (the faction it is kept for)
		a.Mark("kept");
		a.Raw(0x50);                                      // push eax
		a.Raw(0x57);                                      // push edi                (owner)
		CallLog(a, log, LogMoveOk);
		a.J32("done", 0xE9);                              // jmp done
		a.Mark("refused");
		a.Raw(0x6A, 0x00);                                // push 0                  ([esp] = reason bits)
		a.Raw(0x8B, 0x4E, 0x1C);                          // mov ecx,[esi+1Ch]
		a.Call(0x106D1D70);                               // character busy
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x74, "r2");                                 // jz r2
		a.Raw(0x83, 0x0C, 0x24, 0x01);                    // or dword ptr [esp],1
		a.Mark("r2");
		a.Raw(0x8B, 0x8B, 0x9C, 0x14, 0x00, 0x00);        // mov ecx,[ebx+149Ch]     (movement manager)
		a.Call(0x108B99F0);                               // a mover's stop is shown
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x74, "r3");                                 // jz r3
		a.Raw(0x56);                                      // push esi
		a.Raw(0x8B, 0x8B, 0x9C, 0x14, 0x00, 0x00);        // mov ecx,[ebx+149Ch]
		a.Call(0x108B99E0);                               // is it this mover's
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x75, "r3");                                 // jnz r3
		a.Raw(0x83, 0x0C, 0x24, 0x02);                    // or dword ptr [esp],2
		a.Mark("r3");
		a.Raw(0x8B, 0x8B, 0x98, 0x14, 0x00, 0x00);        // mov ecx,[ebx+1498h]     (world)
		a.Call(CurrentOrProxyFn);
		a.Raw(0x57);                                      // push edi                (f)
		a.Raw(0x50);                                      // push eax                (cur-or-proxy)
		a.Call(groupAllows);
		a.Raw(0x83, 0xC4, 0x08);                          // add esp,8
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x75, "r4");                                 // jnz r4
		a.Raw(0x83, 0x0C, 0x24, 0x04);                    // or dword ptr [esp],4
		a.Mark("r4");
		a.Raw(0x8B, 0x8B, 0xA4, 0x14, 0x00, 0x00);        // mov ecx,[ebx+14A4h]     (pending battle)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "r5");                                 // jz r5
		a.Raw(0x8B, 0x41, 0x50);                          // mov eax,[ecx+50h]       (its state)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "r5");                                 // jz r5
		a.Raw(0x83, 0xF8, 0x0A);                          // cmp eax,0Ah
		a.J8(0x74, "r5");                                 // je r5
		a.Raw(0x83, 0x0C, 0x24, 0x08);                    // or dword ptr [esp],8
		a.Mark("r5");
		a.Raw(0x8B, 0x8B, 0xA8, 0x14, 0x00, 0x00);        // mov ecx,[ebx+14A8h]     (pending actions)
		a.Call(0x101BE5D0);                               // one is queued
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x74, "r6");                                 // jz r6
		a.Raw(0x83, 0x0C, 0x24, 0x10);                    // or dword ptr [esp],10h
		a.Mark("r6");
		a.Raw(0x8D, 0x8B, 0x50, 0x15, 0x00, 0x00);        // lea ecx,[ebx+1550h]     (MP turn timer)
		a.Call(0x105B4160);                               // it runs
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x74, "r7");                                 // jz r7
		a.Raw(0x83, 0x0C, 0x24, 0x20);                    // or dword ptr [esp],20h
		a.Mark("r7");
		a.Raw(0x8B, 0xCE);                                // mov ecx,esi
		a.Call(0x106BC690);                               // mover state allows it
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x75, "r8");                                 // jnz r8
		a.Raw(0x83, 0x0C, 0x24, 0x40);                    // or dword ptr [esp],40h
		a.Mark("r8");
		a.Raw(0xFF, 0x34, 0x24);                          // push dword ptr [esp]    (reason bits)
		a.Raw(0x57);                                      // push edi                (owner)
		CallLog(a, log, LogMoveRefused);
		a.Raw(0x83, 0xC4, 0x04);                          // add esp,4               (the bits)
		a.Mark("done");
		a.Raw(0x58);                                      // pop eax                 (the result)
		a.Raw(0x5D);                                      // pop ebp
		a.Raw(0x5F);                                      // pop edi
		a.Raw(0x5E);                                      // pop esi
		a.Raw(0x5B);                                      // pop ebx
		a.Raw(0xC2, 0x10, 0x00);                          // ret 10h
		a.Resolve();
		return at;
	}

	static uint EmitClickLog(Asm a, uint log) {
		// replaces "call FUN_111943e0" (thiscall(cursor; ui, flag) ret 8: sends the cursor's order) at 11129E27 (click
		// order FUN_11129a30) and 1115199D (the cursor the hover stored): logs the order type [cursor+7Ch] (0 = none,
		// the red cross) and the owner of the cursor's character [cursor+78h] (FUN_1118c060 reads its +254h itself).
		// A line of this PC only (UI); then the original call. entry: ecx = cursor, two arguments pushed; the flags are
		// dead at a call
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad
		a.Raw(0x8B, 0xF1);                                // mov esi,ecx             (cursor)
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Raw(0x8B, 0x4E, 0x78);                          // mov ecx,[esi+78h]       (character)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "noowner");                            // jz noowner
		a.Raw(0x81, 0xC1, 0x54, 0x02, 0x00, 0x00);        // add ecx,254h
		a.Call(OwnerOf);
		a.Mark("noowner");
		a.Raw(0x50);                                      // push eax                (owner)
		a.Raw(0xFF, 0x76, 0x7C);                          // push dword ptr [esi+7Ch] (order type)
		CallLog(a, log, LogClick);
		a.Raw(0x61);                                      // popad
		a.Jmp(0x111943E0);
		a.Resolve();
		return at;
	}

	static uint EmitForeignPending(Asm a) {
		// cdecl(campaign, f) -> eax = 1 if the pending actions ([campaign+14A8h], list head at +0, next at node+4) hold
		// another clan's negotiation (vtable 115FCE00, +8 = the faction negotiating), another clan's dilemma (115FD168,
		// +8 = the clan choosing; build 0.26: CCQ_MAKE_DILEMMA_CHOICE answers the head, so a negotiation opened on top
		// would take the choice and the dilemma would stay with its panel closed) or another clan's popup (the four
		// popup nodes of OwnActionTurn, +8 = the acting character); else 0. Keeps every register but eax.
		uint at = a.Here;
		a.Raw(0x53);                                      // push ebx
		a.Raw(0x56);                                      // push esi
		a.Raw(0x57);                                      // push edi
		a.Raw(0x51);                                      // push ecx
		a.Raw(0x52);                                      // push edx                (campaign at +18h, f at +1Ch)
		EmitGroupPtr(a, 7, 0x115FCE00);                   // edi = the negotiation vtable
		a.Raw(0x8B, 0x74, 0x24, 0x18);                    // mov esi,[esp+18h]       (campaign)
		a.Raw(0x8B, 0xB6, 0xA8, 0x14, 0x00, 0x00);        // mov esi,[esi+14A8h]     (pending actions)
		a.Raw(0x85, 0xF6);                                // test esi,esi
		a.J8(0x74, "none");                               // jz none
		a.Raw(0x8B, 0x36);                                // mov esi,[esi]           (head)
		a.Mark("loop");
		a.Raw(0x85, 0xF6);                                // test esi,esi
		a.J8(0x74, "none");                               // jz none
		a.Raw(0x8B, 0x06);                                // mov eax,[esi]           (vtable)
		a.Raw(0x2B, 0xC7);                                // sub eax,edi
		a.J8(0x75, "notneg");                             // jne notneg
		a.Mark("byclan");
		a.Raw(0x8B, 0x46, 0x08);                          // mov eax,[esi+8]         (the faction negotiating / choosing)
		a.Raw(0x3B, 0x44, 0x24, 0x1C);                    // cmp eax,[esp+1Ch]
		a.J8(0x75, "found");                              // jne found
		a.J8(0xEB, "next");                               // jmp next
		a.Mark("notneg");
		a.Raw(0x3D); D32(a, 0x115FD168u - 0x115FCE00u);   // cmp eax,368h            (a dilemma)
		a.J8(0x74, "byclan");                             // je byclan
		a.Raw(0x3D); D32(a, 0x115FCFB8u - 0x115FCE00u);   // cmp eax,1B8h            (move options)
		a.J8(0x74, "popup");                              // je popup
		a.Raw(0x3D); D32(a, 0x115FD02Cu - 0x115FCE00u);   // cmp eax,22Ch            (attack on a character)
		a.J8(0x74, "popup");                              // je popup
		a.Raw(0x3D); D32(a, 0x115FD488u - 0x115FCE00u);   // cmp eax,688h            (the character node 115FD488)
		a.J8(0x74, "popup");                              // je popup
		a.Raw(0x3D); D32(a, 0x115FD4F4u - 0x115FCE00u);   // cmp eax,6F4h            (the object node 115FD4F4)
		a.J8(0x75, "next");                               // jne next
		a.Mark("popup");
		a.Raw(0x8B, 0x4E, 0x08);                          // mov ecx,[esi+8]         (the acting character)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "next");                               // jz next
		a.Raw(0x81, 0xC1, 0x54, 0x02, 0x00, 0x00);        // add ecx,254h
		a.Call(OwnerOf);                                  // eax = its faction
		a.Raw(0x3B, 0x44, 0x24, 0x1C);                    // cmp eax,[esp+1Ch]
		a.J8(0x75, "found");                              // jne found
		a.Mark("next");
		a.Raw(0x8B, 0x76, 0x04);                          // mov esi,[esi+4]         (next)
		a.J8(0xEB, "loop");                               // jmp loop
		a.Mark("found");
		a.Raw(0xB8, 0x01, 0x00, 0x00, 0x00);              // mov eax,1
		a.J8(0xEB, "out");                                // jmp out
		a.Mark("none");
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Mark("out");
		a.Raw(0x5A);                                      // pop edx
		a.Raw(0x59);                                      // pop ecx
		a.Raw(0x5F);                                      // pop edi
		a.Raw(0x5E);                                      // pop esi
		a.Raw(0x5B);                                      // pop ebx
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitOwnActionTurn(Asm a, uint groupSlot, uint groupAllows, uint foreignPending) {
		// Lua IsPlayersTurn FUN_11141720, replaces "cmp eax,[ecx+2Ch] / sete cl / movzx ecx,cl" at 1114174C (9 bytes).
		// It decides whether ToggleDiplomacyPopup opens the diplomacy panel and, in the panel, whether the local player
		// acts as the proposer (in turn) or as the receiver of an offer (out of turn).
		// - The lead of a running group (local == current): vanilla true, but false while another clan's negotiation,
		//   dilemma or popup is pending (ForeignPending), so its panel answers a member's offer as the receiver.
		// - A group member that hasn't ended (milestone 2): true while nothing is pending, so it can open diplomacy; also
		//   while the head pending action is its own: a node whose activation shows the move-options popup for its
		//   character at +8 (FUN_11153910 opens it on the PC whose clan owns that character): move options 115FCFB8 (a
		//   move into a clan at peace), the attack node 115FD02C (CCQ_CHARACTER_ATTACK on a character: FUN_105f2d60,
		//   fix 4b), its siblings 115FD488 / 115FD4F4 (FUN_105f2f60 / FUN_105f3060, same channel [campaign+3C0h]); or a
		//   negotiation node (vtable 115FCE00, +8 = the faction negotiating) it opened. So the popup's DeclareWar opens
		//   its diplomacy panel and the panel's exit finalises the pending action (fix 4: without the panel the Lua
		//   stops on a nil panel and the pending action blocks everyone).
		// - Without a running group: vanilla (local == current).
		// entry: eax = local faction, ecx = world, esi = ui, edi = Lua state (kept); eax, ecx, edx and the flags are
		// dead (11141755 pushes ecx as the result)
		uint at = a.Here;
		a.Raw(0x3B, 0x41, 0x2C);                          // cmp eax,[ecx+2Ch]       (replaced: local == current)
		a.J32("member", 0x0F, 0x85);                      // jne member
		a.Raw(0x8B, 0xC8);                                // mov ecx,eax             (local)
		a.Call(groupSlot);                                // eax = its slot, edx = &group
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J32("yes", 0x0F, 0x85);                         // jnz yes                 (not the lead of a group: vanilla)
		a.Raw(0x83, 0x3A, 0x02);                          // cmp dword ptr [edx],2
		a.J32("yes", 0x0F, 0x82);                         // jb yes                  (no group running)
		a.Raw(0x51);                                      // push ecx                (f = local)
		a.Raw(0x8B, 0x86, 0x98, 0x0A, 0x00, 0x00);        // mov eax,[esi+0A98h]     (model)
		a.Raw(0xFF, 0x70, 0x08);                          // push dword ptr [eax+8]  (campaign)
		a.Call(foreignPending);
		a.Raw(0x83, 0xC4, 0x08);                          // add esp,8
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J32("no", 0x0F, 0x85);                          // jnz no
		a.J32("yes", 0xE9);                               // jmp yes
		a.Mark("member");
		a.Raw(0x8B, 0xD0);                                // mov edx,eax             (local)
		a.Raw(0x52);                                      // push edx                (f)
		a.Raw(0xFF, 0x71, 0x2C);                          // push dword ptr [ecx+2Ch] (cur)
		a.Call(groupAllows);                              // keeps ecx and edx
		a.Raw(0x83, 0xC4, 0x08);                          // add esp,8
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x74, "no");                                 // jz no                   (no group, not a member, or ended)
		a.Raw(0x8B, 0x8E, 0x98, 0x0A, 0x00, 0x00);        // mov ecx,[esi+0A98h]     (model)
		a.Raw(0x8B, 0x49, 0x08);                          // mov ecx,[ecx+8]         (campaign)
		a.Raw(0x8B, 0x89, 0xA8, 0x14, 0x00, 0x00);        // mov ecx,[ecx+14A8h]     (pending actions)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "no");                                 // jz no
		a.Raw(0x8B, 0x09);                                // mov ecx,[ecx]           (head)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "yes");                                // jz yes                  (nothing pending: its turn)
		a.Raw(0xE8, 0x00, 0x00, 0x00, 0x00);              // call $+5
		uint popAt = a.Here;
		a.Raw(0x58);                                      // pop eax
		a.Raw(0x05); D32(a, unchecked(0x115FCE00u - popAt));   // add eax, negotiation vtable - popAt
		a.Raw(0x39, 0x01);                                // cmp [ecx],eax
		a.J8(0x75, "notneg");                             // jne notneg
		a.Raw(0x39, 0x51, 0x08);                          // cmp [ecx+8],edx         (its own negotiation)
		a.J8(0x74, "yes");                                // je yes
		a.J8(0xEB, "no");                                 // jmp no
		a.Mark("notneg");
		a.Raw(0x05); D32(a, 0x115FCFB8u - 0x115FCE00u);   // add eax, move-options vtable - negotiation vtable
		a.Raw(0xF7, 0xD8);                                // neg eax
		a.Raw(0x03, 0x01);                                // add eax,[ecx]           (head's vtable - move-options vtable)
		a.J8(0x74, "popup");                              // je popup
		a.Raw(0x83, 0xF8, (byte)(0x115FD02Cu - 0x115FCFB8u));   // cmp eax,74h        (attack on a character)
		a.J8(0x74, "popup");                              // je popup
		a.Raw(0x3D); D32(a, 0x115FD488u - 0x115FCFB8u);   // cmp eax,4D0h            (the character node 115FD488)
		a.J8(0x74, "popup");                              // je popup
		a.Raw(0x3D); D32(a, 0x115FD4F4u - 0x115FCFB8u);   // cmp eax,53Ch            (the object node 115FD4F4)
		a.J8(0x75, "no");                                 // jne no
		a.Mark("popup");
		a.Raw(0x8B, 0x49, 0x08);                          // mov ecx,[ecx+8]         (the acting character)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "no");                                 // jz no
		a.Raw(0x52);                                      // push edx
		a.Raw(0x81, 0xC1, 0x54, 0x02, 0x00, 0x00);        // add ecx,254h
		a.Call(OwnerOf);                                  // eax = its faction
		a.Raw(0x5A);                                      // pop edx
		a.Raw(0x3B, 0xC2);                                // cmp eax,edx
		a.J8(0x74, "yes");                                // je yes
		a.Mark("no");
		a.Raw(0x33, 0xC9);                                // xor ecx,ecx
		a.Jmp(0x11141755);
		a.Mark("yes");
		a.Raw(0xB9, 0x01, 0x00, 0x00, 0x00);              // mov ecx,1
		a.Jmp(0x11141755);
		a.Resolve();
		return at;
	}

	static uint EmitLocalAsCurIfAllowed(Asm a, uint groupAllows) {
		// replaces "call FUN_11124580" (ecx = ui -> eax = local faction; changes only eax) at 11142F57 (Lua
		// MultiplayerPlayerOutOfTurn FUN_11142f20: true shows "player X saved" instead of the save dialog) and 1122FF86
		// (HudClanButton vt+8 FUN_1122ff50: the Clan button is inactive in MP unless local == current). Both compare
		// the result with esi = current next. Returns current when GroupAllows(current, local), so a member that hasn't
		// ended counts as in turn; else local, or ~current for the lead after its own end (local == current).
		uint at = a.Here;
		a.Call(0x11124580);                               // eax = local (replaced call)
		a.Raw(0x52);                                      // push edx
		a.Raw(0x50);                                      // push eax                (f = local)
		a.Raw(0x56);                                      // push esi                (cur)
		a.Call(groupAllows);                              // keeps ecx and edx
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.Raw(0x58);                                      // pop eax                 (cur)
		a.Raw(0x5A);                                      // pop edx                 (local)
		a.J8(0x75, "out");                                // jnz out
		a.Raw(0x8B, 0xC2);                                // mov eax,edx
		a.Raw(0x3B, 0xC6);                                // cmp eax,esi
		a.J8(0x75, "out");                                // jne out
		a.Raw(0xF7, 0xD0);                                // not eax                 (the lead has ended: any other value)
		a.Mark("out");
		a.Raw(0x5A);                                      // pop edx
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitUnitPanelZF(Asm a, uint groupAllows) {
		// replaces "mov eax,[eax+2Ch] / cmp eax,[ecx+0B0h]" (9 bytes, a jne to the inactive branch follows) at 112457A9,
		// 1124ED39, 1125458A, 11254772: the unit panels' disband / scupper buttons FUN_11245750, FUN_1124ece0,
		// FUN_11254520, FUN_11254710, active only when local == current. entry: eax = world, ecx = model.
		// Exit: ZF = GroupAllows(cur, local), eax = cur as before, every other register kept.
		uint at = a.Here;
		a.Raw(0x8B, 0x40, 0x2C);                          // mov eax,[eax+2Ch]       (cur)
		a.Raw(0xFF, 0xB1, 0xB0, 0x00, 0x00, 0x00);        // push dword ptr [ecx+0B0h] (f = local)
		a.Raw(0x50);                                      // push eax                (cur)
		a.Call(groupAllows);                              // keeps ecx and edx
		a.Raw(0x83, 0xF8, 0x01);                          // cmp eax,1               (ZF = allowed)
		a.Raw(0x58);                                      // pop eax                 (cur)
		a.Raw(0x8D, 0x64, 0x24, 0x04);                    // lea esp,[esp+4]         (keeps the flags)
		a.Raw(0xC3);                                      // ret
		return at;
	}

	static uint EmitDisbandOwn(Asm a) {
		// replaces "call FUN_10698630" (thiscall(char) -> al = may be disbanded now) at the four UI sites that lead to
		// CCQ_DISBAND_AGENT: 1125463B (disband button state FUN_11254520), 11245849 (its click FUN_11245750), 11245B29
		// (the disband FUN_11245a90) and 111EDD85 (the confirmation's OK, code without a Ghidra function at 111EDD40).
		// FUN_10698630 accepts a character of any group member that hasn't ended (NeqCurF at 1069867B; the command's
		// handler FUN_108860d0 needs that on every PC), and the panels test only that the local clan may act
		// (UnitPanelZF), so a member could disband another member's agents. Vanilla gets "own character" from local ==
		// current; here a character of another human clan (+6A0h) is refused. An AI clan's character passes as before
		// (the rebels of a revolution's proxy turn). entry: ecx = char; the callers test al and reload edx and ecx.
		// Keeps ecx and edx.
		uint at = a.Here;
		a.Raw(0x52);                                      // push edx
		a.Raw(0x51);                                      // push ecx                (char)
		a.Call(DisbandAllowed);                           // al = may be disbanded now (replaced call)
		a.Raw(0x59);                                      // pop ecx
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x74, "out");                                // jz out
		a.Raw(0x51);                                      // push ecx
		a.Raw(0x81, 0xC1, 0x54, 0x02, 0x00, 0x00);        // add ecx,254h
		a.Call(OwnerOf);                                  // eax = its clan
		a.Raw(0x59);                                      // pop ecx
		a.Raw(0x80, 0xB8, 0xA0, 0x06, 0x00, 0x00, 0x00);  // cmp byte ptr [eax+6A0h],0 (human)
		a.J8(0x74, "yes");                                // je yes                  (an AI clan)
		EmitGroupPtr(a, 2, CampaignUiGlobal);             // edx = &ui global
		a.Raw(0x8B, 0x12);                                // mov edx,[edx]           (ui)
		a.Raw(0x85, 0xD2);                                // test edx,edx
		a.J8(0x74, "no");                                 // jz no
		a.Raw(0x8B, 0x92, 0x98, 0x0A, 0x00, 0x00);        // mov edx,[edx+0A98h]     (model)
		a.Raw(0x3B, 0x82, 0xB0, 0x00, 0x00, 0x00);        // cmp eax,[edx+0B0h]      (local)
		a.Raw(0x0F, 0x94, 0xC0);                          // sete al
		a.J8(0xEB, "out");                                // jmp out
		a.Mark("no");
		a.Raw(0x32, 0xC0);                                // xor al,al
		a.J8(0xEB, "out");                                // jmp out
		a.Mark("yes");
		a.Raw(0xB0, 0x01);                                // mov al,1
		a.Mark("out");
		a.Raw(0x5A);                                      // pop edx
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitDemandActor(Asm a, uint groupAllows) {
		// replaces "call FUN_1070b4a0" (thiscall(world) -> current-or-proxy) at 11143D98 (Lua PreBattleDemandSurrender
		// FUN_11143d60) and 111798B2 (the pre-battle panel's DemandSurrender FUN_11179890): the faction that
		// CCQ_DEMAND_SURRENDER names. A group member that hasn't ended names itself (the local faction) instead of the
		// lead. entry: ecx = world; after the call eax is stored, ecx is reloaded, edx is dead (both sites).
		uint at = a.Here;
		a.Raw(0x51);                                      // push ecx                (world)
		a.Call(CurrentOrProxyFn);                         // eax = current-or-proxy (replaced call)
		a.Raw(0x59);                                      // pop ecx
		EmitGroupPtr(a, 2, UiGlobal);                     // edx = &ui
		a.Raw(0x8B, 0x12);                                // mov edx,[edx]
		a.Raw(0x8B, 0x92, 0x98, 0x0A, 0x00, 0x00);        // mov edx,[edx+0A98h]     (model)
		a.Raw(0x8B, 0x92, 0xB0, 0x00, 0x00, 0x00);        // mov edx,[edx+0B0h]      (local)
		a.Raw(0x3B, 0xD0);                                // cmp edx,eax
		a.J8(0x74, "out");                                // je out
		a.Raw(0x50);                                      // push eax                (current-or-proxy)
		a.Raw(0x52);                                      // push edx                (f = local)
		a.Raw(0xFF, 0x71, 0x2C);                          // push dword ptr [ecx+2Ch] (cur)
		a.Call(groupAllows);                              // keeps ecx and edx
		a.Raw(0x83, 0xC4, 0x08);                          // add esp,8
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.Raw(0x58);                                      // pop eax                 (current-or-proxy)
		a.J8(0x74, "out");                                // jz out
		a.Raw(0x8B, 0xC2);                                // mov eax,edx             (local)
		a.Mark("out");
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitNegotiationGate(Asm a, uint groupSlot, uint foreignPending, uint negotiationLog, uint log) {
		// replaces "call FUN_10692d90" (thiscall(campaign; f1, f2, 1) ret 0Ch, result unused) at 10884342 in
		// CCQ_DIPLOMACY_BEGIN_NEGOTIATION FUN_108842f0, in front of NegotiationLog. There is one negotiation slot
		// ([campaign+14D4h]) and the PROPOSE / ACCEPT / DECLINE commands act on it without naming a sender, so in a
		// running group (the current faction is the lead of 2+ members) a negotiation is dropped while another clan's
		// negotiation, dilemma or popup is pending (two members picking a clan within the network delay; the UI side,
		// UiNegotiationGate, stops it otherwise). Simulation: every PC decides the same.
		uint at = a.Here;
		a.Raw(0x51);                                      // push ecx                (campaign; f1 at +0Ch, f2 at +10h)
		a.Raw(0x8B, 0x81, 0x98, 0x14, 0x00, 0x00);        // mov eax,[ecx+1498h]     (world)
		a.Raw(0x8B, 0x48, 0x2C);                          // mov ecx,[eax+2Ch]       (cur)
		a.Call(groupSlot);                                // eax = cur's slot, edx = &group
		a.Raw(0x59);                                      // pop ecx                 (campaign)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x75, "pass");                               // jnz pass                (cur isn't the lead of a group)
		a.Raw(0x83, 0x3A, 0x02);                          // cmp dword ptr [edx],2
		a.J8(0x72, "pass");                               // jb pass                 (no group running)
		a.Raw(0xFF, 0x74, 0x24, 0x04);                    // push dword ptr [esp+4]  (f1)
		a.Raw(0x51);                                      // push ecx                (campaign)
		a.Call(foreignPending);
		a.Raw(0x83, 0xC4, 0x08);                          // add esp,8
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "pass");                               // jz pass
		a.Raw(0xFF, 0x74, 0x24, 0x08);                    // push dword ptr [esp+8]  (f2)
		a.Raw(0xFF, 0x74, 0x24, 0x08);                    // push dword ptr [esp+8]  (f1)
		CallLog(a, log, LogNegotiationDropped);
		a.Raw(0xC2, 0x0C, 0x00);                          // ret 0Ch                 (dropped)
		a.Mark("pass");
		a.Jmp(negotiationLog);
		a.Resolve();
		return at;
	}

	static uint EmitUiNegotiationGate(Asm a, uint groupSlot, uint foreignPending, uint log) {
		// replaces "call FUN_1110e1b0" (thiscall(new object; L, 1) ret 8, the constructor that sends
		// CCQ_DIPLOMACY_BEGIN_NEGOTIATION) at 11152230 in the Lua UIDiplomacyNegotiation(player, opponent) FUN_11152200,
		// which diplomacy_panel Initialise(faction) calls when a clan is picked. The panel can be open (relations list,
		// no negotiation) while another member's negotiation or popup becomes pending; picking a clan then would act on
		// that negotiation. In a running group with another clan's negotiation, dilemma or popup pending (as this PC sees
		// it), the object isn't built and the binding returns nil: no command is sent and the panel's offers do nothing
		// (its Lua stops on the nil negotiation; closing the panel works). The object's memory is left (small, rare).
		// Only the outgoing form: the ctor sends the command only when the last argument is a string (the factions);
		// otherwise it wraps an incoming negotiation (RequestDiplomacy, the receiver of another player's offer), which
		// must pass (build 0.12 and earlier gave the receiver an empty panel).
		// entry: ecx = edi = the new object, esi = Lua state; the caller pushes nil and returns 1 when edi = 0.
		uint at = a.Here;
		a.Raw(0x51);                                      // push ecx                (the object)
		a.Raw(0x6A, 0xFF);                                // push -1
		a.Raw(0x56);                                      // push esi                (L)
		a.Call(LuaType);                                  // lua_type(L, -1), the ctor's own test
		a.Raw(0x83, 0xC4, 0x08);                          // add esp,8
		a.Raw(0x83, 0xF8, 0x04);                          // cmp eax,4               (LUA_TSTRING)
		a.J8(0x75, "ctor");                               // jne ctor                (an incoming negotiation)
		EmitGroupPtr(a, 0, UiGlobal);                     // eax = &ui
		a.Raw(0x8B, 0x00);                                // mov eax,[eax]
		a.Raw(0x8B, 0x80, 0x98, 0x0A, 0x00, 0x00);        // mov eax,[eax+0A98h]     (model)
		a.Raw(0xFF, 0xB0, 0xB0, 0x00, 0x00, 0x00);        // push dword ptr [eax+0B0h] (f = local)
		a.Raw(0x8B, 0x40, 0x08);                          // mov eax,[eax+8]         (campaign)
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0x80, 0x98, 0x14, 0x00, 0x00);        // mov eax,[eax+1498h]     (world)
		a.Raw(0x8B, 0x48, 0x2C);                          // mov ecx,[eax+2Ch]       (cur)
		a.Call(groupSlot);                                // eax = cur's slot, edx = &group
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x75, "pass");                               // jnz pass                (cur isn't the lead of a group)
		a.Raw(0x83, 0x3A, 0x02);                          // cmp dword ptr [edx],2
		a.J8(0x72, "pass");                               // jb pass                 (no group running)
		a.Call(foreignPending);                           // (campaign, local)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "pass");                               // jz pass
		a.Raw(0x8B, 0x44, 0x24, 0x04);                    // mov eax,[esp+4]         (local)
		a.Raw(0x89, 0x04, 0x24);                          // mov [esp],eax           (Log pops id and two arguments: local, local)
		CallLog(a, log, LogNegotiationUiBlocked);
		a.Raw(0x59);                                      // pop ecx
		a.Raw(0x33, 0xFF);                                // xor edi,edi             (the caller pushes nil)
		a.Raw(0xC2, 0x08, 0x00);                          // ret 8
		a.Mark("pass");
		a.Raw(0x83, 0xC4, 0x08);                          // add esp,8
		a.Mark("ctor");
		a.Raw(0x59);                                      // pop ecx                 (the object)
		a.Jmp(0x1110E1B0);
		a.Resolve();
		return at;
	}

	static uint EmitOpenNegotiationsGate(Asm a, uint groupSlot, uint foreignPending, uint log) {
		// jumped to from 111D7230, the entry of the diplomacy panel's OpenNegotiations FUN_111d7230 (thiscall(panel; x)
		// ret 4, returns 0): the relations list's "start negotiations" button, which hides the list and calls the
		// panel's Lua Initialise(faction). The panel can be open on the relations list while another member's
		// negotiation or popup becomes pending; then (same test as UiNegotiationGate) the click does nothing and the
		// list stays, instead of a negotiation view without a negotiation (no buttons, Cancel stops on the nil
		// negotiation in its Lua). entry: ecx = the panel; eax, edx are free.
		uint at = a.Here;
		a.Raw(0x51);                                      // push ecx                (the panel)
		EmitGroupPtr(a, 0, UiGlobal);                     // eax = &ui
		a.Raw(0x8B, 0x00);                                // mov eax,[eax]
		a.Raw(0x8B, 0x80, 0x98, 0x0A, 0x00, 0x00);        // mov eax,[eax+0A98h]     (model)
		a.Raw(0xFF, 0xB0, 0xB0, 0x00, 0x00, 0x00);        // push dword ptr [eax+0B0h] (f = local)
		a.Raw(0x8B, 0x40, 0x08);                          // mov eax,[eax+8]         (campaign)
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0x80, 0x98, 0x14, 0x00, 0x00);        // mov eax,[eax+1498h]     (world)
		a.Raw(0x8B, 0x48, 0x2C);                          // mov ecx,[eax+2Ch]       (cur)
		a.Call(groupSlot);                                // eax = cur's slot, edx = &group
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x75, "pass");                               // jnz pass                (cur isn't the lead of a group)
		a.Raw(0x83, 0x3A, 0x02);                          // cmp dword ptr [edx],2
		a.J8(0x72, "pass");                               // jb pass                 (no group running)
		a.Call(foreignPending);                           // (campaign, local)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "pass");                               // jz pass
		a.Raw(0x8B, 0x44, 0x24, 0x04);                    // mov eax,[esp+4]         (local)
		a.Raw(0x89, 0x04, 0x24);                          // mov [esp],eax           (Log pops id and two arguments: local, local)
		CallLog(a, log, LogNegotiationUiBlocked);
		a.Raw(0x59);                                      // pop ecx
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Raw(0xC2, 0x04, 0x00);                          // ret 4
		a.Mark("pass");
		a.Raw(0x83, 0xC4, 0x08);                          // add esp,8
		a.Raw(0x59);                                      // pop ecx                 (the panel)
		a.Raw(0x83, 0xEC, 0x54);                          // sub esp,54h             (replaced)
		a.Raw(0x53);                                      // push ebx                (replaced)
		a.Raw(0x56);                                      // push esi                (replaced)
		a.Raw(0x8B, 0xF1);                                // mov esi,ecx             (replaced)
		a.Jmp(0x111D7237);
		a.Resolve();
		return at;
	}

	static uint EmitPfTurnStart(Asm a, uint pfFocusFor) {
		// replaces "call FUN_106fa800" at 105FD550 in the faction turn start FUN_105fd090 (ebx = the faction starting,
		// ecx = campaign = [[ebx+8Ch]+8]): after the vanilla set-up for the current faction, set the pathfinder up for
		// the faction whose turn starts if it is a non-lead group member (PfFocusFor), so its new units find the way to
		// their general and its characters reset with its own map view (fix 5). eax, ecx, edx are dead after the call
		uint at = a.Here;
		a.Call(PfTurnFocus);                              // FUN_106fa800(campaign) (replaced call)
		a.Raw(0x53);                                      // push ebx                (f)
		a.Raw(0x8B, 0x83, 0x8C, 0x00, 0x00, 0x00);        // mov eax,[ebx+8Ch]
		a.Raw(0xFF, 0x70, 0x08);                          // push dword ptr [eax+8]  (campaign)
		a.Call(pfFocusFor);
		a.Raw(0xC3);                                      // ret
		return at;
	}

	static uint EmitGroupStartPf(Asm a, uint groupStart, uint pfRestore) {
		// thiscall(world), what 10701DB0 jumps to: GroupStart, then back to the turn's set-up (the last member's turn
		// start left the pathfinder set up for that member; the rest of the transition expects the lead's)
		uint at = a.Here;
		a.Raw(0x51);                                      // push ecx                (world)
		a.Call(groupStart);
		a.Raw(0x58);                                      // pop eax
		a.Raw(0x8B, 0x40, 0x2C);                          // mov eax,[eax+2Ch]       (lead)
		a.Raw(0x8B, 0x80, 0x8C, 0x00, 0x00, 0x00);        // mov eax,[eax+8Ch]
		a.Raw(0xFF, 0x70, 0x08);                          // push dword ptr [eax+8]  (campaign)
		a.Call(pfRestore);
		a.Raw(0xC3);                                      // ret
		return at;
	}

	static uint EmitBattleNewLog(Asm a, uint log) {
		// replaces "call FUN_105e6dc0" (thiscall(pb): opens the vote if +55h) right after a pending battle is created, at
		// 106EA3B9 (FUN_106e9f60, ecx = [campaign+14A4h]) and 106EA603 (FUN_106ea4a0, siege): logs the sides' factions
		// ([side+0Ch], attacker side +60h, defender +64h), the battle kind +58h, autoresolve +54h / human vote +55h and
		// every pre-battle entry ([pb+7Ch] count, [pb+80h] 16-byte entries: +0 the faction key as an engine string,
		// +0Ch ready), the key resolved with FUN_106cdde0(world; key) (a lookup, read-only). Then the original call.
		// entry: ecx = pb; no arguments
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad
		a.Raw(0x8B, 0xF1);                                // mov esi,ecx             (pb)
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Raw(0x8B, 0x4E, 0x64);                          // mov ecx,[esi+64h]       (defender side)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "nodef");                              // jz nodef
		a.Raw(0x8B, 0x41, 0x0C);                          // mov eax,[ecx+0Ch]       (its faction)
		a.Mark("nodef");
		a.Raw(0x50);                                      // push eax
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Raw(0x8B, 0x4E, 0x60);                          // mov ecx,[esi+60h]       (attacker side)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "noatt");                              // jz noatt
		a.Raw(0x8B, 0x41, 0x0C);                          // mov eax,[ecx+0Ch]
		a.Mark("noatt");
		a.Raw(0x50);                                      // push eax
		CallLog(a, log, LogBattleNew);
		a.Raw(0x0F, 0xB7, 0x46, 0x54);                    // movzx eax,word ptr [esi+54h] (autoresolve, human vote)
		a.Raw(0x50);                                      // push eax
		a.Raw(0xFF, 0x76, 0x58);                          // push dword ptr [esi+58h] (kind)
		CallLog(a, log, LogBattleKind);
		a.Raw(0x8B, 0xBE, 0x80, 0x00, 0x00, 0x00);        // mov edi,[esi+80h]       (entries)
		a.Raw(0x8B, 0x5E, 0x7C);                          // mov ebx,[esi+7Ch]       (count)
		a.Mark("next");
		a.Raw(0x85, 0xDB);                                // test ebx,ebx
		a.J8(0x74, "done");                               // jz done
		a.Raw(0x8B, 0x46, 0x30);                          // mov eax,[esi+30h]       (model)
		a.Raw(0x8B, 0x40, 0x08);                          // mov eax,[eax+8]         (campaign)
		a.Raw(0x8B, 0x88, 0x98, 0x14, 0x00, 0x00);        // mov ecx,[eax+1498h]     (world)
		a.Raw(0x57);                                      // push edi                (key)
		a.Call(0x106CDDE0);                               // eax = faction or 0; keeps ebx, esi, edi
		a.Raw(0x0F, 0xB6, 0x4F, 0x0C);                    // movzx ecx,byte ptr [edi+0Ch] (ready)
		a.Raw(0x51);                                      // push ecx
		a.Raw(0x50);                                      // push eax
		CallLog(a, log, LogBattleEntry);
		a.Raw(0x83, 0xC7, 0x10);                          // add edi,10h
		a.Raw(0x4B);                                      // dec ebx
		a.J8(0xEB, "next");                               // jmp next
		a.Mark("done");
		a.Raw(0x61);                                      // popad
		a.Jmp(0x105E6DC0);
		a.Resolve();
		return at;
	}

	static uint EmitBattleStateLog(Asm a, uint log) {
		// state setter FUN_1057fca0 (thiscall(sm = pb+4Ch; state) ret 4, every caller is pending-battle code), replaces
		// "mov eax,[esp+4] / push esi" at its entry (5 bytes): logs old [sm+4] -> new when they differ. eax and the
		// flags are dead at the entry
		// Since build 0.23 also the end of RetreatView: at state 10 the map view a member's siege retreat set goes back
		// to the current clan ([sm] = the campaign, the state machine's owner)
		uint at = a.Here;
		a.Raw(0x8B, 0x44, 0x24, 0x04);                    // mov eax,[esp+4]         (new)
		a.Raw(0x3B, 0x41, 0x04);                          // cmp eax,[ecx+4]         (old)
		a.J8(0x74, "same");                               // je same
		a.Raw(0x50);                                      // push eax
		a.Raw(0xFF, 0x71, 0x04);                          // push dword ptr [ecx+4]
		CallLog(a, log, LogBattleState);
		a.Mark("same");
		a.Raw(0x83, 0x7C, 0x24, 0x04, 0x0A);              // cmp dword ptr [esp+4],0Ah (back to idle?)
		a.J8(0x75, "keep");                               // jne keep
		a.Raw(0x57);                                      // push edi
		a.Raw(0x52);                                      // push edx
		EmitGroupPtr(a, 7, RetreatViewVa);                // edi = &retreatView
		a.Raw(0x8B, 0x07);                                // mov eax,[edi]
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "restore");                            // jz restore              (no retreat set the view)
		a.Raw(0xC7, 0x07, 0x00, 0x00, 0x00, 0x00);        // mov dword ptr [edi],0
		a.Raw(0x8B, 0x11);                                // mov edx,[ecx]           (campaign)
		a.Raw(0x85, 0xD2);                                // test edx,edx
		a.J8(0x74, "restore");                            // jz restore
		a.Raw(0x39, 0x82, 0x9C, 0x15, 0x00, 0x00);        // cmp [edx+159Ch],eax     (still ours?)
		a.J8(0x75, "restore");                            // jne restore             (engine code changed it since)
		a.Raw(0xC7, 0x82, 0x9C, 0x15, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00);   // mov dword ptr [edx+159Ch],0
		a.Mark("restore");
		a.Raw(0x5A);                                      // pop edx
		a.Raw(0x5F);                                      // pop edi
		a.Mark("keep");
		a.Raw(0x8B, 0x44, 0x24, 0x04);                    // mov eax,[esp+4]         (replaced)
		a.Raw(0x56);                                      // push esi                (replaced)
		a.Jmp(0x1057FCA5);
		a.Resolve();
		return at;
	}

	// ---- a member's retreat from a siege (build 0.23; NOTES "Siege: a member retreats, then clicks the castle again") -
	// Retreat in a siege's pre-battle screen (choice 5): the battle's state 9 (FUN_10604260, +C3h) looks for a spot
	// outside the castle's contact zone (FUN_105c5130 -> the way-out search FUN_10802900) and walks the army there,
	// ending the siege. The pathfinder's obstacles (the castle's garrison, re-registered just before the search through
	// FUN_10567050 -> FUN_1077a7d0 -> FUN_1077bd10) are judged from the "viewed" clan FUN_1070b4d0: [campaign+159Ch]
	// when set (only the guard FUN_10750d10 sets it, as the battle's set-up does for each army), else the current
	// clan. Vanilla's retreating attacker is always the current clan; a member's retreat in a shared turn was judged
	// from the lead's view, found the way out blocked, didn't walk back and skipped the siege's end, and the next
	// attack cursor or order on that castle (FUN_1069c7b0) read the half-ended siege's null object: the crash.
	// Fix: while a member's siege retreat runs (from this check to the battle's state 10), the viewed clan is that
	// member, as it is for the current clan in vanilla. Deterministic: set and cleared in the simulation.
	static uint EmitRetreatView(Asm a, uint groupSlot, uint sideRetreat, uint log) {
		// replaces "call FUN_105c4c20" at 10605176 (thiscall(side) -> al: may one of the attacking side's armies
		// retreat), the attacker's branch of state 9 with +C3h. ebx = the pending battle (kept by the callee), ecx = its
		// attacker side ([pb+60h]); the caller tests al and reloads ecx
		uint at = a.Here;
		a.Call(sideRetreat);
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x74, "out");                                // jz out                  (nothing retreats: vanilla)
		a.Raw(0x60);                                      // pushad
		a.Raw(0x8B, 0x4B, 0x60);                          // mov ecx,[ebx+60h]       (the attacker side)
		a.Raw(0x8B, 0x49, 0x0C);                          // mov ecx,[ecx+0Ch]       (its clan, as FUN_105cb330 reads it)
		a.Call(groupSlot);                                // eax = its member slot or -1, edx = &group
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x7E, "done");                               // jle done                (the lead, or not a member: vanilla)
		a.Raw(0x8B, 0x73, 0x30);                          // mov esi,[ebx+30h]       (model)
		a.Raw(0x8B, 0x76, 0x08);                          // mov esi,[esi+8]         (campaign)
		a.Raw(0x8B, 0x86, 0x98, 0x14, 0x00, 0x00);        // mov eax,[esi+1498h]     (world)
		a.Raw(0x8B, 0x40, 0x2C);                          // mov eax,[eax+2Ch]       (current)
		a.Raw(0x3B, 0x42, 0x34);                          // cmp eax,[edx+34h]       (the lead is current)
		a.J8(0x75, "done");                               // jne done
		a.Raw(0x89, 0x8E, 0x9C, 0x15, 0x00, 0x00);        // mov [esi+159Ch],ecx     (the map as the member sees it)
		EmitGroupPtr(a, 7, RetreatViewVa);                // edi = &retreatView
		a.Raw(0x89, 0x0F);                                // mov [edi],ecx           (ours: undone at state 10)
		a.Raw(0x6A, 0x00);                                // push 0                  (a2)
		a.Raw(0x51);                                      // push ecx                (a1: the member)
		CallLog(a, log, LogRetreatView);
		a.Mark("done");
		a.Raw(0x61);                                      // popad
		a.Mark("out");
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitBattleReadyLog(Asm a, uint log) {
		// replaces "call FUN_106fe6c0" (thiscall(campaign; faction, choice, flag) ret 0Ch -> FUN_105b5140(pb+F8h; ...))
		// at 1088A5DD in CCQ_SET_PENDING_BATTLE_READY_TO_START FUN_1088a580: logs the sender and its choice. The first
		// argument is logged as a faction only if it is in the world's list ([world+40h] count, [world+44h] array), so
		// a value that isn't one can't crash the log. entry: ecx = campaign, three arguments pushed
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad
		a.Raw(0x8B, 0x54, 0x24, 0x24);                    // mov edx,[esp+24h]       (first argument)
		a.Raw(0x8B, 0x81, 0x98, 0x14, 0x00, 0x00);        // mov eax,[ecx+1498h]     (world)
		a.Raw(0x8B, 0x70, 0x44);                          // mov esi,[eax+44h]
		a.Raw(0x8B, 0x58, 0x40);                          // mov ebx,[eax+40h]
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Mark("find");
		a.Raw(0x85, 0xDB);                                // test ebx,ebx
		a.J8(0x74, "log");                                // jz log                  (not a faction: "-")
		a.Raw(0x39, 0x16);                                // cmp [esi],edx
		a.J8(0x74, "found");                              // je found
		a.Raw(0x83, 0xC6, 0x04);                          // add esi,4
		a.Raw(0x4B);                                      // dec ebx
		a.J8(0xEB, "find");                               // jmp find
		a.Mark("found");
		a.Raw(0x8B, 0xC2);                                // mov eax,edx
		a.Mark("log");
		a.Raw(0xFF, 0x74, 0x24, 0x28);                    // push dword ptr [esp+28h] (choice)
		a.Raw(0x50);                                      // push eax
		CallLog(a, log, LogBattleReady);
		a.Raw(0x61);                                      // popad
		a.Jmp(0x106FE6C0);
		a.Resolve();
		return at;
	}

	static uint EmitEndMoves(Asm a, uint pfFocusFor, uint pfRestore, uint log) {
		// replaces "call FUN_105b73d0" at 106B4088 in FUN_106b4070 (phase 2, after the current faction's End Turn; asked
		// whenever movement is idle until it returns 0): FUN_105b73d0(f) moves on the first of f's characters whose order
		// is left from the turn ([char+94h], +14h = 1; FUN_108d8f90, which drops the order if the movement manager refuses
		// it). Vanilla only asks the current faction, so the members' queued moves (multi-turn moves, new units walking
		// to their general) never ran. After the lead's, each living non-lead member's in slot order, with its ended bit
		// cleared for the call (all have ended: "closing" GroupAllows would refuse its movers) and the pathfinder set up
		// for it (fix 6b: FUN_108d8f90 first asks the order's vt+10h, whose access test FUN_10874570 runs before the
		// order reaches FUN_106aa660 / PfMoverAct; with the lead's set-up a recruit walking to its general through the
		// member's own land was refused and its order dropped, tenth test), then the turn's set-up again.
		// entry: ecx = current faction; returns al = 1 while something moved on; keeps ebx, esi, edi, ebp
		uint at = a.Here;
		a.Raw(0x53);                                      // push ebx
		a.Raw(0x56);                                      // push esi
		a.Raw(0x57);                                      // push edi
		a.Raw(0x8B, 0xF1);                                // mov esi,ecx             (current)
		a.Call(FactionResumeOrder);                       // FUN_105b73d0(current) (replaced call)
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x75, "moved");                              // jnz moved
		EmitGroupPtr(a, 7, GroupVa);                      // edi = &group
		a.Raw(0x83, 0x3F, 0x02);                          // cmp dword ptr [edi],2
		a.J8(0x7C, "none");                               // jl none                 (no group, or the lead alone)
		a.Raw(0x3B, 0x77, 0x34);                          // cmp esi,[edi+34h]
		a.J8(0x75, "none");                               // jne none                (not this group's lead)
		a.Raw(0xBB, 0x01, 0x00, 0x00, 0x00);              // mov ebx,1               (slot)
		a.Mark("loop");
		a.Raw(0x8B, 0x4C, 0x9F, 0x34);                    // mov ecx,[edi+ebx*4+34h] (member)
		a.Call(FactionIsDead);
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x75, "next");                               // jnz next
		a.Raw(0xFF, 0x77, 0x04);                          // push dword ptr [edi+4]  (ended)
		a.Raw(0x0F, 0xB3, 0x5F, 0x04);                    // btr [edi+4],ebx         (acts as if it hadn't ended)
		a.Raw(0xFF, 0x74, 0x9F, 0x34);                    // push dword ptr [edi+ebx*4+34h] (member)
		a.Raw(0x8B, 0x8E, 0x8C, 0x00, 0x00, 0x00);        // mov ecx,[esi+8Ch]
		a.Raw(0xFF, 0x71, 0x08);                          // push dword ptr [ecx+8]  (campaign)
		a.Call(pfFocusFor);                               // keeps every register and the flags
		a.Raw(0x8B, 0x4C, 0x9F, 0x34);                    // mov ecx,[edi+ebx*4+34h]
		a.Call(FactionResumeOrder);                       // FUN_105b73d0(member)
		a.Raw(0x8F, 0x47, 0x04);                          // pop dword ptr [edi+4]
		a.Raw(0x8B, 0x8E, 0x8C, 0x00, 0x00, 0x00);        // mov ecx,[esi+8Ch]
		a.Raw(0xFF, 0x71, 0x08);                          // push dword ptr [ecx+8]  (campaign)
		a.Call(pfRestore);                                // keeps every register and the flags
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x74, "next");                               // jz next
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0xFF, 0x74, 0x9F, 0x34);                    // push dword ptr [edi+ebx*4+34h]
		CallLog(a, log, LogEndMoves);
		a.J8(0xEB, "moved");                              // jmp moved
		a.Mark("next");
		a.Raw(0x43);                                      // inc ebx
		a.Raw(0x3B, 0x1F);                                // cmp ebx,[edi]
		a.J8(0x7C, "loop");                               // jl loop
		a.Mark("none");
		a.Raw(0x32, 0xC0);                                // xor al,al
		a.J8(0xEB, "out");                                // jmp out
		a.Mark("moved");
		a.Raw(0xB0, 0x01);                                // mov al,1
		a.Mark("out");
		a.Raw(0x5F);                                      // pop edi
		a.Raw(0x5E);                                      // pop esi
		a.Raw(0x5B);                                      // pop ebx
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitResumeMembers(Asm a, uint pfFocusFor, uint pfRestore, uint log) {
		// replaces thunk 1070B490 at 10607876 in the battle driver FUN_10604260, reached once the battle is back in
		// state 10 with +C2h / +C8h set (orders were interrupted): vanilla then re-issues the interrupted orders
		// ([order+16h] set) of the current faction's characters only (1060787B..106078CB), so a member's move that ran
		// into a battle (ninth test, kind 1) stopped for good. First the same loop for each living non-lead member in
		// slot order, with its ended bit cleared for the calls (in the lead's end of turn every member has ended and
		// "closing" GroupAllows would refuse its movers, as in EndMoves) and the pathfinder set up for it (state 10:
		// PfFocusFor acts), then the turn's set-up again; then the replaced call for vanilla's loop.
		// entry: ecx = world, ebx = the pending battle; returns eax = current-or-proxy; keeps ebx, esi, edi, ebp
		uint at = a.Here;
		a.Raw(0x53);                                      // push ebx
		a.Raw(0x56);                                      // push esi
		a.Raw(0x57);                                      // push edi
		a.Raw(0x55);                                      // push ebp
		a.Raw(0x51);                                      // push ecx                (world)
		EmitGroupPtr(a, 7, GroupVa);                      // edi = &group
		a.Raw(0x83, 0x3F, 0x02);                          // cmp dword ptr [edi],2
		a.J32("done", 0x0F, 0x8C);                        // jl done                 (no group, or the lead alone)
		a.Call(CurrentOrProxy);                           // thunk 1070B490(world)
		a.Raw(0x3B, 0x47, 0x34);                          // cmp eax,[edi+34h]
		a.J32("done", 0x0F, 0x85);                        // jne done                (a proxy turn: vanilla)
		a.Raw(0xBD, 0x01, 0x00, 0x00, 0x00);              // mov ebp,1               (slot)
		a.Mark("loop");
		a.Raw(0x8B, 0x4C, 0xAF, 0x34);                    // mov ecx,[edi+ebp*4+34h] (member)
		a.Call(FactionIsDead);
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J32("next", 0x0F, 0x85);                        // jnz next
		a.Raw(0xFF, 0x77, 0x04);                          // push dword ptr [edi+4]  (ended)
		a.Raw(0x0F, 0xB3, 0x6F, 0x04);                    // btr [edi+4],ebp         (acts as if it hadn't ended)
		a.Raw(0x8B, 0x44, 0xAF, 0x34);                    // mov eax,[edi+ebp*4+34h]
		a.Raw(0x8B, 0xB0, 0x18, 0x07, 0x00, 0x00);        // mov esi,[eax+718h]      (its characters)
		a.Raw(0x8B, 0x88, 0x14, 0x07, 0x00, 0x00);        // mov ecx,[eax+714h]      (count)
		a.Raw(0x8D, 0x14, 0x8E);                          // lea edx,[esi+ecx*4]
		a.Raw(0x52);                                      // push edx                (end)
		a.Mark("char");
		a.Raw(0x3B, 0x34, 0x24);                          // cmp esi,[esp]
		a.J8(0x73, "chars done");                         // jae chars done
		a.Raw(0x8B, 0x06);                                // mov eax,[esi]
		a.Raw(0x8B, 0x00);                                // mov eax,[eax]           (character)
		a.Raw(0x8B, 0x88, 0x94, 0x00, 0x00, 0x00);        // mov ecx,[eax+94h]       (its order)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "char next");                          // jz char next
		a.Raw(0x80, 0x79, 0x16, 0x00);                    // cmp byte ptr [ecx+16h],0 (interrupted)
		a.J8(0x74, "char next");                          // je char next
		a.Raw(0xFF, 0x74, 0xAF, 0x34);                    // push dword ptr [edi+ebp*4+34h] (member)
		a.Raw(0x8B, 0x43, 0x30);                          // mov eax,[ebx+30h]
		a.Raw(0xFF, 0x70, 0x08);                          // push dword ptr [eax+8]  (campaign)
		a.Call(pfFocusFor);                               // keeps every register and the flags
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0x6A, 0x01);                                // push 1
		a.Call(OrderResume);                              // FUN_108d8f20(order; 1, 0, 0), as at 106078C0
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0xFF, 0x74, 0xAF, 0x34);                    // push dword ptr [edi+ebp*4+34h]
		CallLog(a, log, LogResumeMembers);
		a.Mark("char next");
		a.Raw(0x83, 0xC6, 0x04);                          // add esi,4
		a.J8(0xEB, "char");                               // jmp char
		a.Mark("chars done");
		a.Raw(0x5A);                                      // pop edx
		a.Raw(0x8B, 0x43, 0x30);                          // mov eax,[ebx+30h]
		a.Raw(0xFF, 0x70, 0x08);                          // push dword ptr [eax+8]  (campaign)
		a.Call(pfRestore);                                // nothing to undo unless PfFocusFor set it up
		a.Raw(0x8F, 0x47, 0x04);                          // pop dword ptr [edi+4]
		a.Mark("next");
		a.Raw(0x45);                                      // inc ebp
		a.Raw(0x3B, 0x2F);                                // cmp ebp,[edi]
		a.J32("loop", 0x0F, 0x8C);                        // jl loop
		a.Mark("done");
		a.Raw(0x59);                                      // pop ecx                 (world)
		a.Call(CurrentOrProxy);                           // thunk 1070B490(world) (replaced call)
		a.Raw(0x5D);                                      // pop ebp
		a.Raw(0x5F);                                      // pop edi
		a.Raw(0x5E);                                      // pop esi
		a.Raw(0x5B);                                      // pop ebx
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	// ---- log only: pathfinder set-ups at the access decision, pending actions, diplomacy, attacks -----------------
	// None of these change anything the simulation reads (PfBuiltForVa is read only by the log), so they can't desync.

	// eax = the vtable at [esi] as a static address: the image's runtime base is this code's runtime address minus
	// its static offset. Changes eax, edx and the flags
	static void EmitStaticVtable(Asm a) {
		a.Raw(0xE8, 0x00, 0x00, 0x00, 0x00);              // call $+5
		uint popAt = a.Here;
		a.Raw(0x5A);                                      // pop edx
		a.Raw(0x81, 0xEA); D32(a, popAt - ImageBase);     // sub edx,popAt-ImageBase (runtime image base)
		a.Raw(0x8B, 0x06);                                // mov eax,[esi]
		a.Raw(0x2B, 0xC2);                                // sub eax,edx
		a.Raw(0x05); D32(a, ImageBase);                   // add eax,ImageBase
	}

	static uint EmitPfBuiltFor(Asm a) {
		// FUN_1081a7e0(sub; f) (thiscall ret 4: one sub-view's region flags for f, the part of every pathfinder set-up
		// that decides territory access; called by the faction set-ups FUN_10778500 / FUN_10778890 / FUN_10778f10)
		// replaces "sub esp,10h / push ebx / mov ebx,ecx" at its entry (6 bytes): remembers f. Unlike [pf+1F4h] this
		// also follows the engine's temporary set-ups (keep 0)
		uint at = a.Here;
		a.Raw(0x50);                                      // push eax
		a.Raw(0x51);                                      // push ecx
		EmitGroupPtr(a, 0, PfBuiltForVa);                 // eax = &builtFor
		a.Raw(0x8B, 0x4C, 0x24, 0x0C);                    // mov ecx,[esp+0Ch]       (f)
		a.Raw(0x89, 0x08);                                // mov [eax],ecx
		a.Raw(0x59);                                      // pop ecx
		a.Raw(0x58);                                      // pop eax
		a.Raw(0x83, 0xEC, 0x10);                          // sub esp,10h             (replaced)
		a.Raw(0x53);                                      // push ebx                (replaced)
		a.Raw(0x8B, 0xD9);                                // mov ebx,ecx             (replaced)
		a.Jmp(0x1081A7E6);
		return at;
	}

	static uint EmitAccessLog(Asm a, uint log) {
		// replaces "call FUN_107a2bf0" (thiscall(pf; char, dest, FLT_MAX) ret 0Ch -> al) in FUN_10874640 (108746B1) and
		// its twin FUN_10874570 (108745E1). Reached when a human's character can't reach dest under the pathfinder's
		// current set-up (FUN_1078fad0); FUN_107a2bf0 tests whether it could if the destination region's owner let it
		// through, and if so the caller pushes the "declare war / military access" popup. Logs the character's owner,
		// the faction the region flags were built for, the kept faction [pf+1F4h] and the result.
		// entry: ecx = pf, three arguments pushed
		uint at = a.Here;
		a.Raw(0x51);                                      // push ecx                (pf)
		a.Raw(0xFF, 0x74, 0x24, 0x10);                    // push dword ptr [esp+10h] (FLT_MAX)
		a.Raw(0xFF, 0x74, 0x24, 0x10);                    // push dword ptr [esp+10h] (dest)
		a.Raw(0xFF, 0x74, 0x24, 0x10);                    // push dword ptr [esp+10h] (char)
		a.Call(0x107A2BF0);                               // the replaced call
		a.Raw(0x59);                                      // pop ecx
		a.Raw(0x60);                                      // pushad                  (char at [esp+24h])
		a.Raw(0x8B, 0xD9);                                // mov ebx,ecx             (pf)
		a.Raw(0x0F, 0xB6, 0xF0);                          // movzx esi,al            (result)
		a.Raw(0x8B, 0x4C, 0x24, 0x24);                    // mov ecx,[esp+24h]       (char)
		a.Raw(0x81, 0xC1, 0x54, 0x02, 0x00, 0x00);        // add ecx,254h
		a.Call(OwnerOf);                                  // eax = its owner
		a.Raw(0x8B, 0xF8);                                // mov edi,eax
		EmitGroupPtr(a, 0, PfBuiltForVa);                 // eax = &builtFor
		a.Raw(0xFF, 0x30);                                // push dword ptr [eax]
		a.Raw(0x57);                                      // push edi
		CallLog(a, log, LogAccessBlocked);
		a.Raw(0x56);                                      // push esi
		a.Raw(0xFF, 0xB3, 0xF4, 0x01, 0x00, 0x00);        // push dword ptr [ebx+1F4h] (kept faction)
		CallLog(a, log, LogAccessKept);
		a.Raw(0x61);                                      // popad                   (eax = the result)
		a.Raw(0xC2, 0x0C, 0x00);                          // ret 0Ch
		return at;
	}

	static uint EmitClickPfLog(Asm a, uint clickLog, uint log) {
		// in front of ClickLog where the UI sends an order (11129E27 inside the click order, which runs with the local
		// member's set-up; 1115199D, the cursor the hover stored): the pathfinder set-up at that moment, this PC only
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad
		EmitGroupPtr(a, 3, UiGlobal);                     // ebx = &ui
		a.Raw(0x8B, 0x1B);                                // mov ebx,[ebx]
		a.Raw(0x85, 0xDB);                                // test ebx,ebx
		a.J8(0x74, "skip");                               // jz skip
		a.Raw(0x8B, 0x9B, 0x98, 0x0A, 0x00, 0x00);        // mov ebx,[ebx+0A98h]     (model)
		a.Raw(0x85, 0xDB);                                // test ebx,ebx
		a.J8(0x74, "skip");                               // jz skip
		a.Raw(0x8B, 0x5B, 0x08);                          // mov ebx,[ebx+8]         (campaign)
		a.Raw(0x85, 0xDB);                                // test ebx,ebx
		a.J8(0x74, "skip");                               // jz skip
		a.Raw(0x8B, 0x9B, 0xA4, 0x0E, 0x00, 0x00);        // mov ebx,[ebx+0EA4h]     (pathfinder)
		a.Raw(0x85, 0xDB);                                // test ebx,ebx
		a.J8(0x74, "skip");                               // jz skip
		a.Raw(0xFF, 0xB3, 0xF4, 0x01, 0x00, 0x00);        // push dword ptr [ebx+1F4h] (kept faction)
		EmitGroupPtr(a, 0, PfBuiltForVa);                 // eax = &builtFor
		a.Raw(0xFF, 0x30);                                // push dword ptr [eax]
		CallLog(a, log, LogClickPf);
		a.Mark("skip");
		a.Raw(0x61);                                      // popad
		a.Jmp(clickLog);
		a.Resolve();
		return at;
	}

	static uint EmitPendingPushLog(Asm a, uint log) {
		// FUN_105ea330(holder; node) (thiscall ret 4: pushes a pending action onto [campaign+14A8h], see "Pending
		// actions") replaces "push esi / mov esi,ecx / mov ecx,[esp+8]" at its entry (7 bytes): logs the node's vtable
		// and whether another action was already waiting
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad                  (node at [esp+24h], ecx = holder)
		a.Raw(0x8B, 0x74, 0x24, 0x24);                    // mov esi,[esp+24h]
		a.Raw(0x85, 0xF6);                                // test esi,esi
		a.J8(0x74, "skip");                               // jz skip
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Raw(0x83, 0x39, 0x00);                          // cmp dword ptr [ecx],0   (head)
		a.Raw(0x0F, 0x95, 0xC0);                          // setne al
		a.Raw(0x50);                                      // push eax
		EmitStaticVtable(a);                              // eax = node's vtable
		a.Raw(0x50);                                      // push eax
		CallLog(a, log, LogPendingPush);
		a.Mark("skip");
		a.Raw(0x61);                                      // popad
		a.Raw(0x56);                                      // push esi                (replaced)
		a.Raw(0x8B, 0xF1);                                // mov esi,ecx             (replaced)
		a.Raw(0x8B, 0x4C, 0x24, 0x08);                    // mov ecx,[esp+8]         (replaced)
		a.Jmp(0x105EA337);
		a.Resolve();
		return at;
	}

	static uint EmitPendingPopLog(Asm a, uint log) {
		// FUN_105b60e0(holder) (thiscall: pops the head pending action, applies and deletes it; from
		// CCQ_FINALISE_PENDING_ACTION, the agent / ally-war answers and the per-tick countdown) replaces "push esi /
		// mov esi,ecx / push edi / mov edi,[esi]" at its entry (6 bytes): logs the head's vtable and whether another
		// action waits behind it
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad                  (ecx = holder)
		a.Raw(0x8B, 0x31);                                // mov esi,[ecx]           (head)
		a.Raw(0x85, 0xF6);                                // test esi,esi
		a.J8(0x74, "skip");                               // jz skip
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Raw(0x83, 0x7E, 0x04, 0x00);                    // cmp dword ptr [esi+4],0 (next)
		a.Raw(0x0F, 0x95, 0xC0);                          // setne al
		a.Raw(0x50);                                      // push eax
		EmitStaticVtable(a);                              // eax = head's vtable
		a.Raw(0x50);                                      // push eax
		CallLog(a, log, LogPendingPop);
		a.Mark("skip");
		a.Raw(0x61);                                      // popad
		a.Raw(0x56);                                      // push esi                (replaced)
		a.Raw(0x8B, 0xF1);                                // mov esi,ecx             (replaced)
		a.Raw(0x57);                                      // push edi                (replaced)
		a.Raw(0x8B, 0x3E);                                // mov edi,[esi]           (replaced)
		a.Jmp(0x105B60E6);
		a.Resolve();
		return at;
	}

	static uint EmitPopApply(Asm a, uint pfFocusFor, uint pfRestore) {
		// replaces "mov eax,[edi] / call [eax+4]" at 105B60F1 (5 bytes) in the pop FUN_105b60e0: the head node's apply.
		// For the four popup nodes (move options 115FCFB8, the attack node 115FD02C, its siblings 115FD488 / 115FD4F4;
		// +8 = the acting character, as in ForeignPending) the apply runs with the pathfinder set up for that character's
		// clan (PfFocusFor: a non-lead member while the lead is current, else the turn's set-up), then back (PfRestore).
		// Vanilla shows these popups only to the current clan, whose set-up is in force when they close; a member's held
		// order was re-checked with the lead's (the move-options apply FUN_105b6b40: FUN_1078fad0 / FUN_1078f780 /
		// FUN_10791560, then the order), so after Declare war the member's move or landing was dropped (the lead isn't
		// at war with that clan). The campaign is [[char+160h]+8], as FUN_105b6b40 reads it.
		// entry: ecx = edi = the node (unlinked from the list), esi = the holder; 105B60F6 reloads eax and ecx, so eax,
		// ecx and edx are dead (the replaced call clobbered them too). Keeps ebx, esi, edi, ebp.
		uint at = a.Here;
		a.Raw(0x53);                                      // push ebx
		a.Raw(0x55);                                      // push ebp
		a.Raw(0x8B, 0xE9);                                // mov ebp,ecx             (node)
		a.Raw(0x33, 0xDB);                                // xor ebx,ebx             (campaign to restore: none yet)
		EmitGroupPtr(a, 0, 0x115FCFB8);                   // eax = the move-options vtable
		a.Raw(0x8B, 0x55, 0x00);                          // mov edx,[ebp]           (node's vtable)
		a.Raw(0x2B, 0xD0);                                // sub edx,eax
		a.J8(0x74, "popup");                              // je popup                (move options)
		a.Raw(0x83, 0xFA, (byte)(0x115FD02Cu - 0x115FCFB8u));   // cmp edx,74h        (attack on a character)
		a.J8(0x74, "popup");                              // je popup
		a.Raw(0x81, 0xFA); D32(a, 0x115FD488u - 0x115FCFB8u);   // cmp edx,4D0h       (the character node 115FD488)
		a.J8(0x74, "popup");                              // je popup
		a.Raw(0x81, 0xFA); D32(a, 0x115FD4F4u - 0x115FCFB8u);   // cmp edx,53Ch       (the object node 115FD4F4)
		a.J8(0x75, "apply");                              // jne apply
		a.Mark("popup");
		a.Raw(0x8B, 0x4D, 0x08);                          // mov ecx,[ebp+8]         (the acting character)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "apply");                              // jz apply
		a.Raw(0x8B, 0x81, 0x60, 0x01, 0x00, 0x00);        // mov eax,[ecx+160h]      (model)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "apply");                              // jz apply
		a.Raw(0x8B, 0x58, 0x08);                          // mov ebx,[eax+8]         (campaign)
		a.Raw(0x85, 0xDB);                                // test ebx,ebx
		a.J8(0x74, "apply");                              // jz apply
		a.Raw(0x81, 0xC1, 0x54, 0x02, 0x00, 0x00);        // add ecx,254h
		a.Call(OwnerOf);                                  // eax = its clan
		a.Raw(0x50);                                      // push eax                (f)
		a.Raw(0x53);                                      // push ebx                (campaign)
		a.Call(pfFocusFor);
		a.Mark("apply");
		a.Raw(0x8B, 0xCD);                                // mov ecx,ebp
		a.Raw(0x8B, 0x01);                                // mov eax,[ecx]
		a.Raw(0xFF, 0x50, 0x04);                          // call dword ptr [eax+4]  (replaced: the apply)
		a.Raw(0x85, 0xDB);                                // test ebx,ebx
		a.J8(0x74, "out");                                // jz out
		a.Raw(0x53);                                      // push ebx                (campaign)
		a.Call(pfRestore);
		a.Mark("out");
		a.Raw(0x5D);                                      // pop ebp
		a.Raw(0x5B);                                      // pop ebx
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitNegotiationLog(Asm a, uint log) {
		// replaces "call FUN_10692d90" (thiscall(campaign; f1, f2, 1) ret 0Ch) at 10884342 in
		// CCQ_DIPLOMACY_BEGIN_NEGOTIATION FUN_108842f0
		uint at = a.Here;
		a.Raw(0xFF, 0x74, 0x24, 0x08);                    // push dword ptr [esp+8]  (f2)
		a.Raw(0xFF, 0x74, 0x24, 0x08);                    // push dword ptr [esp+8]  (f1)
		CallLog(a, log, LogNegotiation);
		a.Jmp(0x10692D90);
		return at;
	}

	static uint EmitWarLog(Asm a, uint log) {
		// replaces "call FUN_107a4bd0" ([f1+53Ch]; f2, 1, 1) at 108840E2 in CCQ_DECLARE_WAR FUN_10883fc0, where
		// ebp = f1 and ebx = f2 (loaded at 10884001 / 1088400D, read again after the call)
		uint at = a.Here;
		a.Raw(0x53);                                      // push ebx                (f2)
		a.Raw(0x55);                                      // push ebp                (f1)
		CallLog(a, log, LogWar);
		a.Jmp(0x107A4BD0);
		return at;
	}

	static uint EmitAttackLog(Asm a, uint log) {
		// replaces "call FUN_106e4f60" (the attack gate, thiscall(campaign; f) ret 4 -> al; NeqCurF sits inside it at
		// 106E4F73) at 1088381B in CCQ_CHARACTER_ATTACK FUN_10883780, which then hands the attack to the movement manager
		// (FUN_1085a820). Both clans are taken from the characters, not from the command's faction argument: esi = the
		// attacking character, the handler's [esp+8] = the target character (checked non-zero before the call).
		// entry: ecx = campaign, f pushed; the target is at [esp+10h]
		uint at = a.Here;
		a.Raw(0xFF, 0x74, 0x24, 0x04);                    // push dword ptr [esp+4]  (f)
		a.Call(AttackAllowed);                            // the replaced call
		a.Raw(0x60);                                      // pushad                  (target at [esp+30h])
		a.Raw(0x0F, 0xB6, 0xF8);                          // movzx edi,al            (result)
		a.Raw(0x8B, 0x4C, 0x24, 0x30);                    // mov ecx,[esp+30h]       (target)
		a.Raw(0x81, 0xC1, 0x54, 0x02, 0x00, 0x00);        // add ecx,254h
		a.Call(OwnerOf);                                  // eax = the target's owner
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8D, 0x8E, 0x54, 0x02, 0x00, 0x00);        // lea ecx,[esi+254h]      (attacker)
		a.Call(OwnerOf);                                  // eax = the attacker's owner
		a.Raw(0x50);                                      // push eax
		a.Raw(0x85, 0xFF);                                // test edi,edi
		a.J8(0x74, "refused");                            // jz refused
		CallLog(a, log, LogAttackOk);
		a.J8(0xEB, "done");                               // jmp done
		a.Mark("refused");
		CallLog(a, log, LogAttackRefused);
		a.Mark("done");
		a.Raw(0x61);                                      // popad                   (al = the result)
		a.Raw(0xC2, 0x04, 0x00);                          // ret 4
		a.Resolve();
		return at;
	}

	static uint EmitMessageLog(Asm a, uint log) {
		// the thunk 1104EBC0 ("jmp FUN_110bd000": the event-message callback the campaign keeps at [obj+C4h], see "Event
		// messages"; nothing else jumps there) jumps here instead: logs who sent the message (the model's return address,
		// not found statically) and what its check object [event+2Ch] answers at vt+8 (show it; FUN_110bd000 and
		// FUN_110bd790 ask it too, so asking once more changes nothing (?)). FUN_110bd000 calls vt+14h on it without a
		// null test, the end only with one; null here logs vtable 0, "don't show".
		// entry: [esp] = the caller's return address, [esp+4] = the event (cdecl); flags and eax/ecx/edx are dead
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad                  (return address at [esp+20h], event at [esp+24h])
		a.Raw(0x8B, 0x7C, 0x24, 0x24);                    // mov edi,[esp+24h]       (event)
		a.Raw(0x85, 0xFF);                                // test edi,edi
		a.J8(0x74, "skip");                               // jz skip
		a.Raw(0x33, 0xDB);                                // xor ebx,ebx             (the check's vtable)
		a.Raw(0x33, 0xED);                                // xor ebp,ebp             (its answer)
		a.Raw(0x8B, 0x77, 0x2C);                          // mov esi,[edi+2Ch]       (the check)
		a.Raw(0x85, 0xF6);                                // test esi,esi
		a.J8(0x74, "nocheck");                            // jz nocheck
		EmitStaticVtable(a);                              // eax = the check's vtable
		a.Raw(0x8B, 0xD8);                                // mov ebx,eax
		a.Raw(0x8B, 0xCE);                                // mov ecx,esi
		a.Raw(0x8B, 0x06);                                // mov eax,[esi]
		a.Raw(0xFF, 0x50, 0x08);                          // call dword ptr [eax+8]  (show it?)
		a.Raw(0x0F, 0xB6, 0xE8);                          // movzx ebp,al
		a.Mark("nocheck");
		a.Raw(0x53);                                      // push ebx                (a2: the check's vtable)
		a.Raw(0x8D, 0x74, 0x24, 0x24);                    // lea esi,[esp+24h]       (-> the return address)
		EmitStaticVtable(a);                              // eax = the return address as a static address
		a.Raw(0x50);                                      // push eax                (a1)
		a.Raw(0x85, 0xED);                                // test ebp,ebp
		a.J8(0x74, "hide");                               // jz hide
		CallLog(a, log, LogMessageShow);
		a.J8(0xEB, "skip");                               // jmp skip
		a.Mark("hide");
		CallLog(a, log, LogMessageHide);
		a.Mark("skip");
		a.Raw(0x61);                                      // popad
		a.Jmp(0x110BD000);                                // the replaced jmp
		a.Resolve();
		return at;
	}

	// ---- the clans of a shared turn at the top of the screen (UI only, each PC on its own) ----------------------------
	// The campaign HUD's top display, layout `ui\campaign ui\ai_turns` (callback TemplateAiTurns, vtable 11704438), shows
	// whose turn it is to players who aren't current: the current clan in the middle slot flag_3 in colour, the two
	// clans before and after it in turn order in flag_1/2 and flag_4/5, grey (the layout's shader set_greyscale_t0). Its
	// only builder is FUN_11128d60(ui; f), from the transition's listener (campaign+A0h, which runs before GroupStart),
	// the campaign UI's constructor and the pending-battle listener; the lead's own PC never gets it. During a shared
	// turn every PC shows the clans of the group instead (at most five: the layout's slots), left to right in turn
	// order, evenly spaced, in colour while a clan plays and grey once it has ended its part, the PC's own clan with the
	// glow ring, each flag with its player's name under it. Nothing here feeds the simulation, so PCs differ (as vanilla's display does). The state in .data,
	// after the attack table:
	const uint HudVa = AttackTableVa + AttackDwords * 4;   // +00 the campaign UI our display was built for (0 = none)
	                                           // +04 shown[5]: members[0..4] when it was built, 0 past count
	                                           // +18 generation: +1 per display built
	                                           // +1C, +20, +24: the display component, ended bits and generation the
	                                           //     row and its colours were last set for
	                                           // +28 the local clan's slot among the shown (-1: not shown)
	const uint HudLastDword = HudVa + 0x28;
	const uint CampaignUiGlobal = 0x11BC8FE0;  // the campaign UI (set at 1110ADA9 in its constructor FUN_111092e0), the HUD's ui
	const uint UiRootGlobal = 0x11BBE364;      // [+18h]: the UI root's Lua handle object (FUN_1127a130)
	const uint FlagsBuild = 0x11128D60;        // thiscall(ui; f) ret 4: the vanilla display for f's turn (never f = local)
	const uint FlagsCreate = 0x11126F60;       // thiscall(ui; root, &name, &flag, &prev1, &prev2, &next1, &next2) ret 1Ch: Lua CreateEndTurnFlagsDisplay
	const uint FlagsClose = 0x11126F30;        // stdcall(root) ret 4: Lua CloseEndTurnFlagsDisplay()
	const uint RootHandle = 0x1127A130;        // thiscall([11BBE364]+18h) -> eax = the root's Lua handle
	const uint FactionFlagPath = 0x1111C590;   // thiscall(ui; &wide out, f) ret 8 -> eax = &out: its flag folder (empty for f = 0)
	const uint FactionName = 0x105D7F40;       // thiscall(f; 0) ret 4 -> eax = its name (a wide string the faction owns)
	const uint WideToStr = 0x100EE660;         // thiscall(&wide; &str) ret 4: constructs the engine string str from it
	const uint WideFree = 0x100ED830;          // thiscall(&wide)
	const uint StrEmpty = 0x100ED040;          // thiscall(&str): an empty engine string (12 bytes)
	const uint StrFromC = 0x100ECFA0;          // thiscall(&str; char*) ret 4
	const uint StrFree = 0x100A0B00;           // thiscall(&str)
	const uint FindChild = 0x10F8CF70;         // thiscall(comp; &str) ret 4 -> eax = its descendant of that name, 0 if none
	const uint SetShader = 0x10FAD5B0;         // cdecl(comp, &str technique, &16-byte params, 0): on comp and all its children
	const uint SetVisible = 0x10F9C360;        // thiscall(comp; bool) ret 4
	const uint GreyTechnique = 0x116EFD08;     // "set_greyscale_t0"
	const uint NormalTechnique = 0x116F3664;   // "normal_t0"
	const uint GreyParams = 0x11725070;        // {1.0f, 0.4f, 0, 0}: the greyed look FUN_111ed360 gives with it
	const uint GlowName = 0x116F0BE0;          // "glow"
	const uint SetText = 0x10F9D010;           // thiscall(comp; &wide, bool every state) ret 8: its current state's text (Lua SetStateText)
	const uint TextWidth = 0x10F9EA80;         // thiscall(comp; &wide) ret 4 -> eax = its width in px on one line, current state's font (Lua WidthOfTextLine)
	const uint WideFromRange = 0x100EBDF0;     // thiscall(&wide, +0 = its length preset; wchar_t* begin, end) ret 8: room for that length, the range copied
	const uint MpSession = 0x106A5B70;         // thiscall(model) -> eax = [model+70h] + 8, 0 outside MP
	const uint FactionKey = 0x105ECEF0;        // thiscall(f) -> eax = [f+51Ch], its key (a static "rebels" when dead)
	const uint ImageMetrics = 0x10F9B820;      // thiscall(comp; image, x, y, w, h) ret 14h: that image in each state (Lua SetImageMetrics)
	const uint ImageColour = 0x10F9B250;       // thiscall(comp; image, &ARGB) ret 8: its colour in each state (Lua SetImageColour)
	const uint HudCoverColour = 0xFFDCE3E8;    // opaque light grey-white: a flag at 40% over it looks whitened, faded
	// the components of HudGroupFlags' strings s = 0..4, 7 bytes each: flag_path (flag_3), prev_flag_1, next_flag_1,
	// prev_flag_2, next_flag_2
	const string HudSlotNames = "flag_3\0flag_2\0flag_4\0flag_1\0flag_5\0";
	const string HudNameLine = "dy_name\0";    // the name line under the flags (its child dy_timer is the countdown)

	// The HUD hooks' data (the slot names) goes after all other code, like Log's; HudPtr's "add reg, item - popAt"
	// offsets are filled in then (EmitHudData)
	class DataFix { public int Pos; public uint PopAt; public string Item; }
	static List<DataFix> hudDataFixes;

	static void HudPtr(Asm a, int r, string item) {
		a.Raw(0xE8, 0x00, 0x00, 0x00, 0x00);              // call $+5
		uint popAt = a.Here;
		a.Raw((byte)(0x58 + r));                          // pop r
		a.Raw(0x81, (byte)(0xC0 + r), 0, 0, 0, 0);        // add r, item - popAt
		hudDataFixes.Add(new DataFix { Pos = a.Bytes.Count - 4, PopAt = popAt, Item = item });
	}

	static void EmitHudData(Asm a) {
		var at = new Dictionary<string, uint>();
		foreach (var f in hudDataFixes) {
			if (!at.ContainsKey(f.Item)) { at[f.Item] = a.Here; a.Bytes.AddRange(Encoding.ASCII.GetBytes(f.Item)); }
			SetImm32(a, f.Pos, at[f.Item] - f.PopAt);
		}
	}

	static uint EmitHudGroupFlags(Asm a, uint log) {
		// stdcall(ui) ret 4, keeps every register: shows the running group (count >= 2) on the top display through the
		// game's own FUN_11126f60 (Lua CreateEndTurnFlagsDisplay, which first closes the old one), with the strings made
		// as FUN_11128d60 makes them (11128E29..11128E79). String s = flag_path (flag_3, which the script always fills),
		// prev_flag_1, next_flag_1, prev_flag_2, next_flag_2 (flag_2, flag_4, flag_1, flag_5) gets members[sigma(s)],
		// sigma swapping 0 and L, the local clan's slot among the shown (0 when it isn't shown): so flag_3, the one
		// component the glow ring sits behind (a sibling drawn just before it), carries this PC's own clan. "" hides a
		// slot. HudFlagsRow puts them in a row in member order afterwards. The name line is the lead's (in MP
		// FUN_11126f60 writes "clan (player)" itself; HudFlagsRow empties it for the names under the flags). The local
		// clan is shown too (vanilla's list leaves it out), so every PC shows the same clans. Records what it showed in
		// HudVa. Nothing for a dead lead (as vanilla).
		// Frame: +00 name, +0Ch flag_path, +18h prev_flag_1, +24h prev_flag_2, +30h next_flag_1, +3Ch next_flag_2 (engine
		// strings), +48h the wide flag folder, +54h max(L, 0), +58h L
		int[] slotStr = { 0x0C, 0x18, 0x30, 0x24, 0x3C };
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad
		a.Raw(0x8B, 0x6C, 0x24, 0x24);                    // mov ebp,[esp+24h]       (ui)
		a.Raw(0x83, 0xEC, 0x5C);                          // sub esp,5Ch
		EmitGroupPtr(a, 6, GroupVa);                      // esi = &group
		a.Raw(0x8B, 0x7E, 0x34);                          // mov edi,[esi+34h]       (lead)
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi
		a.Call(FactionIsDead);
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J32("out", 0x0F, 0x85);                         // jnz out
		a.Raw(0x8B, 0x85, 0x98, 0x0A, 0x00, 0x00);        // mov eax,[ebp+0A98h]     (model)
		a.Raw(0x8B, 0x90, 0xB0, 0x00, 0x00, 0x00);        // mov edx,[eax+0B0h]      (local)
		a.Raw(0x8B, 0x0E);                                // mov ecx,[esi]           (count)
		a.Raw(0x83, 0xF9, 0x05);                          // cmp ecx,5
		a.J8(0x76, "n");                                  // jbe n
		a.Raw(0xB9, 0x05, 0x00, 0x00, 0x00);              // mov ecx,5               (shown)
		a.Mark("n");
		a.Raw(0x33, 0xC0);                                // xor eax,eax             (k)
		a.Mark("find");
		a.Raw(0x39, 0x54, 0x86, 0x34);                    // cmp [esi+eax*4+34h],edx (members[k] == local?)
		a.J8(0x74, "found");                              // je found
		a.Raw(0x40);                                      // inc eax
		a.Raw(0x3B, 0xC1);                                // cmp eax,ecx
		a.J8(0x72, "find");                               // jb find
		a.Raw(0x83, 0xC8, 0xFF);                          // or eax,-1               (not shown)
		a.Mark("found");
		a.Raw(0x89, 0x44, 0x24, 0x58);                    // mov [esp+58h],eax       (L)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x79, "swap");                               // jns swap
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Mark("swap");
		a.Raw(0x89, 0x44, 0x24, 0x54);                    // mov [esp+54h],eax       (max(L, 0))
		for (int s = 0; s < 5; s++) {
			if (s == 0)
				a.Raw(0x8B, 0x44, 0x24, 0x54);            // mov eax,[esp+54h]       (sigma(0) = max(L, 0))
			else {
				a.Raw(0xB8, (byte)s, 0x00, 0x00, 0x00);   // mov eax,s
				a.Raw(0x83, 0x7C, 0x24, 0x54, (byte)s);   // cmp dword ptr [esp+54h],s
				a.J8(0x75, "member" + s);                 // jne member              (sigma(s) = s)
				a.Raw(0x33, 0xC0);                        // xor eax,eax             (sigma(L) = 0: the lead)
				a.Mark("member" + s);
			}
			a.Raw(0x8D, 0x4C, 0x24, (byte)slotStr[s]);    // lea ecx,[esp+string s]
			a.Raw(0x3B, 0x06);                            // cmp eax,[esi]           (count)
			a.J8(0x73, "empty" + s);                      // jae empty               (no such member)
			a.Raw(0xFF, 0x74, 0x86, 0x34);                // push dword ptr [esi+eax*4+34h] (members[sigma(s)])
			a.Raw(0x8D, 0x44, 0x24, 0x4C);                // lea eax,[esp+4Ch]       (&wide)
			a.Raw(0x50);                                  // push eax
			a.Raw(0x8B, 0xCD);                            // mov ecx,ebp             (ui)
			a.Call(FactionFlagPath);                      // eax = &wide
			a.Raw(0x8D, 0x4C, 0x24, (byte)slotStr[s]);    // lea ecx,[esp+string s]
			a.Raw(0x51);                                  // push ecx
			a.Raw(0x8B, 0xC8);                            // mov ecx,eax
			a.Call(WideToStr);
			a.Raw(0x8D, 0x4C, 0x24, 0x48);                // lea ecx,[esp+48h]
			a.Call(WideFree);
			a.J8(0xEB, "next" + s);                       // jmp next
			a.Mark("empty" + s);
			a.Call(StrEmpty);                             // (ecx = &string s)
			a.Mark("next" + s);
		}
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi             (lead)
		a.Call(FactionName);                              // eax = its name (wide)
		a.Raw(0x8D, 0x0C, 0x24);                          // lea ecx,[esp]           (name)
		a.Raw(0x51);                                      // push ecx
		a.Raw(0x8B, 0xC8);                                // mov ecx,eax
		a.Call(WideToStr);
		EmitGroupPtr(a, 1, UiRootGlobal);                 // ecx = &root global
		a.Raw(0x8B, 0x09);                                // mov ecx,[ecx]
		a.Raw(0x83, 0xC1, 0x18);                          // add ecx,18h
		a.Call(RootHandle);
		a.Raw(0x8B, 0xD8);                                // mov ebx,eax             (root)
		a.Raw(0x8D, 0x44, 0x24, 0x3C);                    // lea eax,[esp+3Ch]
		a.Raw(0x50);                                      // push eax                (next_flag_2)
		a.Raw(0x8D, 0x44, 0x24, 0x34);                    // lea eax,[esp+34h]
		a.Raw(0x50);                                      // push eax                (next_flag_1)
		a.Raw(0x8D, 0x44, 0x24, 0x2C);                    // lea eax,[esp+2Ch]
		a.Raw(0x50);                                      // push eax                (prev_flag_2)
		a.Raw(0x8D, 0x44, 0x24, 0x24);                    // lea eax,[esp+24h]
		a.Raw(0x50);                                      // push eax                (prev_flag_1)
		a.Raw(0x8D, 0x44, 0x24, 0x1C);                    // lea eax,[esp+1Ch]
		a.Raw(0x50);                                      // push eax                (flag_path)
		a.Raw(0x8D, 0x44, 0x24, 0x14);                    // lea eax,[esp+14h]
		a.Raw(0x50);                                      // push eax                (name)
		a.Raw(0x53);                                      // push ebx                (root)
		a.Raw(0x8B, 0xCD);                                // mov ecx,ebp             (ui)
		a.Call(FlagsCreate);
		foreach (int s in new int[] { 0x00, 0x0C, 0x18, 0x24, 0x30, 0x3C }) {
			if (s == 0) a.Raw(0x8D, 0x0C, 0x24);          // lea ecx,[esp]
			else a.Raw(0x8D, 0x4C, 0x24, (byte)s);        // lea ecx,[esp+s]
			a.Call(StrFree);
		}
		// as FUN_11128d60 ends (11128FF5..11129011): FUN_111f54b0 on [[ui+F50h]+24h] once (in MP it only sets its +128h)
		a.Raw(0x8B, 0x8D, 0x50, 0x0F, 0x00, 0x00);        // mov ecx,[ebp+0F50h]
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "record");                             // jz record
		a.Raw(0x8B, 0x49, 0x24);                          // mov ecx,[ecx+24h]
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J8(0x74, "record");                             // jz record
		a.Raw(0x80, 0xB9, 0x28, 0x01, 0x00, 0x00, 0x00);  // cmp byte ptr [ecx+128h],0
		a.J8(0x75, "record");                             // jne record
		a.Call(0x111F54B0);
		a.Mark("record");
		EmitGroupPtr(a, 0, HudVa);                        // eax = &hud
		a.Raw(0x89, 0x28);                                // mov [eax],ebp           (built for this ui)
		a.Raw(0x33, 0xC9);                                // xor ecx,ecx             (k)
		a.Mark("shown");
		a.Raw(0x33, 0xD2);                                // xor edx,edx
		a.Raw(0x3B, 0x0E);                                // cmp ecx,[esi]           (count)
		a.J8(0x73, "store");                              // jae store
		a.Raw(0x8B, 0x54, 0x8E, 0x34);                    // mov edx,[esi+ecx*4+34h] (members[k])
		a.Mark("store");
		a.Raw(0x89, 0x54, 0x88, 0x04);                    // mov [eax+ecx*4+4],edx   (shown[k])
		a.Raw(0x41);                                      // inc ecx
		a.Raw(0x83, 0xF9, 0x05);                          // cmp ecx,5
		a.J8(0x72, "shown");                              // jb shown
		a.Raw(0x8B, 0x54, 0x24, 0x58);                    // mov edx,[esp+58h]
		a.Raw(0x89, 0x50, 0x28);                          // mov [eax+28h],edx       (L)
		a.Raw(0xFF, 0x40, 0x18);                          // inc dword ptr [eax+18h] (generation)
		a.Raw(0xFF, 0x36);                                // push dword ptr [esi]    (a2: count)
		a.Raw(0x57);                                      // push edi                (a1: lead)
		CallLog(a, log, LogHud);
		a.Mark("out");
		a.Raw(0x83, 0xC4, 0x5C);                          // add esp,5Ch
		a.Raw(0x61);                                      // popad
		a.Raw(0xC2, 0x04, 0x00);                          // ret 4
		a.Resolve();
		return at;
	}

	static uint EmitHudFlagsWrap(Asm a, uint hudGroupFlags) {
		// replaces "call FUN_11128d60" (thiscall(ui; f) ret 4) at 1110C516 (the campaign UI's constructor FUN_111092e0,
		// current != local: after a load or a battle), 11155F27 (the transition's listener FUN_11155ea0, faction !=
		// local) and 11156B0C (the pending-battle listener FUN_11156ac0, current != local). f is the current clan
		// ([world+2Ch], the lead during a shared turn). For the lead of a running group: our display. Otherwise vanilla,
		// which replaces ours, so HudVa forgets it (HudFlagsPoll builds ours again while a group runs).
		// entry: ecx = ui, [esp+4] = f; eax and edx are dead after the call at all three sites
		uint at = a.Here;
		EmitGroupPtr(a, 0, GroupVa);                      // eax = &group
		a.Raw(0x83, 0x38, 0x02);                          // cmp dword ptr [eax],2
		a.J8(0x72, "vanilla");                            // jb vanilla              (no group running)
		a.Raw(0x8B, 0x54, 0x24, 0x04);                    // mov edx,[esp+4]         (f)
		a.Raw(0x3B, 0x50, 0x34);                          // cmp edx,[eax+34h]       (the lead)
		a.J8(0x75, "vanilla");                            // jne vanilla
		a.Raw(0x51);                                      // push ecx                (ui)
		a.Call(hudGroupFlags);
		a.Raw(0xC2, 0x04, 0x00);                          // ret 4
		a.Mark("vanilla");
		EmitGroupPtr(a, 0, HudVa);                        // eax = &hud
		a.Raw(0xC7, 0x00, 0x00, 0x00, 0x00, 0x00);        // mov dword ptr [eax],0   (ours is replaced)
		a.Jmp(FlagsBuild);
		a.Resolve();
		return at;
	}

	static uint EmitHudForget(Asm a, uint target) {
		// replaces a call that closes the display or starts a new campaign UI: HudVa forgets our display, then the
		// call. At 11155EFE "call FUN_11126f30" (stdcall(root), the transition's listener in MP when the new current
		// clan is the local one; the root is pushed, eax is dead after it) and 1110ADBD "call FUN_10f88ae0" (no
		// arguments, right after the campaign UI's constructor FUN_111092e0 stored itself in [11BC8FE0]: a UI rebuilt
		// after a load or a battle may sit at the old one's address). Keeps every register
		uint at = a.Here;
		a.Raw(0x50);                                      // push eax
		EmitGroupPtr(a, 0, HudVa);                        // eax = &hud
		a.Raw(0xC7, 0x00, 0x00, 0x00, 0x00, 0x00);        // mov dword ptr [eax],0
		a.Raw(0x58);                                      // pop eax
		a.Jmp(target);
		return at;
	}

	static uint EmitHudFlagsPoll(Asm a, uint hudGroupFlags) {
		// replaces "call FUN_1120a890" (thiscall(hud), plain ret) at 111DA3B6 in FUN_111da3a0, the campaign HUD's
		// per-frame update (vt+8 of the CampaignHUDInterface; [11BC8FE0] != 0 was tested at 111DA3A3). After the call:
		// while a group of 2+ runs (its lead is [world+2Ch]) and HudVa doesn't show it for this ui (the transition's
		// listener ran before GroupStart, so it saw no group; the lead's PC never gets a display), build ours. With no
		// group, HudVa forgets ours: the next transition's listener closes or replaces it as vanilla. Keeps every
		// register (the caller reloads ecx from edi)
		uint at = a.Here;
		a.Call(0x1120A890);                               // the replaced call
		a.Raw(0x60);                                      // pushad
		EmitGroupPtr(a, 6, GroupVa);                      // esi = &group
		EmitGroupPtr(a, 7, HudVa);                        // edi = &hud
		EmitGroupPtr(a, 0, CampaignUiGlobal);             // eax = &ui global
		a.Raw(0x8B, 0x18);                                // mov ebx,[eax]           (ui)
		a.Raw(0x83, 0x3E, 0x02);                          // cmp dword ptr [esi],2
		a.J8(0x72, "nogroup");                            // jb nogroup
		a.Raw(0x8B, 0x83, 0x98, 0x0A, 0x00, 0x00);        // mov eax,[ebx+0A98h]     (model)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "nogroup");                            // jz nogroup
		a.Raw(0x8B, 0x40, 0x08);                          // mov eax,[eax+8]         (campaign)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "nogroup");                            // jz nogroup
		a.Raw(0x8B, 0x80, 0x98, 0x14, 0x00, 0x00);        // mov eax,[eax+1498h]     (world)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "nogroup");                            // jz nogroup
		a.Raw(0x8B, 0x40, 0x2C);                          // mov eax,[eax+2Ch]       (cur)
		a.Raw(0x3B, 0x46, 0x34);                          // cmp eax,[esi+34h]       (the lead)
		a.J8(0x75, "nogroup");                            // jne nogroup
		a.Raw(0x39, 0x1F);                                // cmp [edi],ebx           (built for this ui?)
		a.J8(0x75, "build");                              // jne build
		a.Raw(0x33, 0xC9);                                // xor ecx,ecx             (k)
		a.Mark("cmp");
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Raw(0x3B, 0x0E);                                // cmp ecx,[esi]           (count)
		a.J8(0x73, "slot");                               // jae slot
		a.Raw(0x8B, 0x44, 0x8E, 0x34);                    // mov eax,[esi+ecx*4+34h] (members[k])
		a.Mark("slot");
		a.Raw(0x3B, 0x44, 0x8F, 0x04);                    // cmp eax,[edi+ecx*4+4]   (shown[k])
		a.J8(0x75, "build");                              // jne build
		a.Raw(0x41);                                      // inc ecx
		a.Raw(0x83, 0xF9, 0x05);                          // cmp ecx,5
		a.J8(0x72, "cmp");                                // jb cmp
		a.J8(0xEB, "out");                                // jmp out                 (ours is up)
		a.Mark("build");
		a.Raw(0x53);                                      // push ebx                (ui)
		a.Call(hudGroupFlags);
		a.J8(0xEB, "out");                                // jmp out
		a.Mark("nogroup");
		a.Raw(0xC7, 0x07, 0x00, 0x00, 0x00, 0x00);        // mov dword ptr [edi],0
		a.Mark("out");
		a.Raw(0x61);                                      // popad
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitHudFlagName(Asm a) {
		// stdcall(flag, f, colour) ret 0Ch, keeps every register: f's player name under its flag, in the flag's own
		// text (its state's font is the layout's bardi_12; the name line dy_name has bardi_18). The state draw
		// FUN_10f8bb40 clips the text to the state (renderer vt+28h with (XOffset + width) x height at 10F8BD01..10F8BE8F,
		// vt+2Ch after it), so the state is made 80 px tall (the image keeps its own metrics, 64 x 64 at 0, 0) and
		// the text bottom-aligned (FUN_10f87480: y = height - text height - YOffset), centred, never split, in colour
		// (the style's +DCh, D3D ARGB; the flags' is transparent). The name is the session's for f's key (vt+18h, as
		// FUN_11126f60's "%S (%S)"), the clan's when it has none (outside MP, a player who left). At most 64 px (the
		// clip starts at the flag's left edge): longer ones lose characters from the end (and trailing spaces) for
		// "...", measured each time (FUN_10f9ea90 lays out one line, never split). SetText relays out only a changed
		// text, so the state's fields are set before it.
		// Frame: +00 the short name (a wide string: +0 length, +4 capacity, +8 characters), +0Ch n
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad
		a.Raw(0x83, 0xEC, 0x10);                          // sub esp,10h
		a.Raw(0x8B, 0x7C, 0x24, 0x34);                    // mov edi,[esp+34h]       (flag)
		a.Raw(0x8B, 0x6C, 0x24, 0x38);                    // mov ebp,[esp+38h]       (f)
		a.Raw(0x8B, 0xB7, 0xB8, 0x00, 0x00, 0x00);        // mov esi,[edi+0B8h]      (its current state)
		a.Raw(0x85, 0xF6);                                // test esi,esi
		a.J32("out", 0x0F, 0x84);                         // jz out
		a.Raw(0xC7, 0x46, 0x2C, 0x00, 0x00, 0xA0, 0x42);  // mov dword ptr [esi+2Ch],80.0f (its height)
		a.Raw(0xC7, 0x46, 0x5C, 0x01, 0x00, 0x00, 0x00);  // mov dword ptr [esi+5Ch],1 (VAlign bottom)
		a.Raw(0xC7, 0x46, 0x60, 0x04, 0x00, 0x00, 0x00);  // mov dword ptr [esi+60h],4 (HAlign centre)
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Raw(0x89, 0x46, 0x64);                          // mov [esi+64h],eax       (XOffset)
		a.Raw(0x89, 0x46, 0x68);                          // mov [esi+68h],eax       (YOffset)
		a.Raw(0xC7, 0x86, 0xA4, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00); // mov dword ptr [esi+0A4h],2 (NeverSplit)
		a.Raw(0x8B, 0x44, 0x24, 0x3C);                    // mov eax,[esp+3Ch]       (colour)
		a.Raw(0x89, 0x86, 0xDC, 0x00, 0x00, 0x00);        // mov [esi+0DCh],eax      (the style's colour)
		EmitGroupPtr(a, 0, CampaignUiGlobal);             // eax = &ui global
		a.Raw(0x8B, 0x00);                                // mov eax,[eax]           (ui)
		a.Raw(0x8B, 0x88, 0x98, 0x0A, 0x00, 0x00);        // mov ecx,[eax+0A98h]     (model)
		a.Call(MpSession);                                // eax = session + 8, 0 outside MP
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "clan");                               // jz clan
		a.Raw(0x8B, 0xD8);                                // mov ebx,eax
		a.Raw(0x8B, 0xCD);                                // mov ecx,ebp
		a.Call(FactionKey);                               // eax = f's key
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0xCB);                                // mov ecx,ebx
		a.Raw(0x8B, 0x11);                                // mov edx,[ecx]
		a.Raw(0xFF, 0x52, 0x18);                          // call dword ptr [edx+18h] (eax = &its player's name, a static empty one if none)
		a.Raw(0x83, 0x38, 0x00);                          // cmp dword ptr [eax],0
		a.J8(0x75, "name");                               // jne name
		a.Mark("clan");
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0x8B, 0xCD);                                // mov ecx,ebp
		a.Call(FactionName);                              // eax = the clan's name
		a.Mark("name");
		a.Raw(0x8B, 0xD8);                                // mov ebx,eax             (the name)
		a.Raw(0x53);                                      // push ebx
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi
		a.Call(TextWidth);
		a.Raw(0x83, 0xF8, 0x40);                          // cmp eax,64
		a.J32("whole", 0x0F, 0x86);                       // jbe whole
		a.Raw(0x8B, 0x03);                                // mov eax,[ebx]           (its length)
		a.Raw(0x83, 0xE8, 0x03);                          // sub eax,3               (n: no longer than the name)
		a.J8(0x79, "try");                                // jns try
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Mark("try");                                    // eax = n
		a.Raw(0x8B, 0x53, 0x08);                          // mov edx,[ebx+8]         (its characters)
		a.Mark("space");
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "cut");                                // jz cut
		a.Raw(0x66, 0x83, 0x7C, 0x42, 0xFE, 0x20);        // cmp word ptr [edx+eax*2-2],20h
		a.J8(0x75, "cut");                                // jne cut
		a.Raw(0x48);                                      // dec eax                 (no space before "...")
		a.J8(0xEB, "space");                              // jmp space
		a.Mark("cut");
		a.Raw(0x89, 0x44, 0x24, 0x0C);                    // mov [esp+0Ch],eax       (n)
		a.Raw(0x8D, 0x48, 0x03);                          // lea ecx,[eax+3]
		a.Raw(0x89, 0x0C, 0x24);                          // mov [esp],ecx           (its length: n + 3)
		a.Raw(0x8D, 0x0C, 0x42);                          // lea ecx,[edx+eax*2]
		a.Raw(0x51);                                      // push ecx                (end)
		a.Raw(0x52);                                      // push edx                (begin)
		a.Raw(0x8D, 0x4C, 0x24, 0x08);                    // lea ecx,[esp+8]         (the short name)
		a.Call(WideFromRange);                            // the first n characters, room for 3 more
		a.Raw(0x8B, 0x44, 0x24, 0x0C);                    // mov eax,[esp+0Ch]
		a.Raw(0x8B, 0x54, 0x24, 0x08);                    // mov edx,[esp+8]         (its characters)
		a.Raw(0xC7, 0x04, 0x42, 0x2E, 0x00, 0x2E, 0x00);  // mov dword ptr [edx+eax*2],2E002Eh ("..")
		a.Raw(0x66, 0xC7, 0x44, 0x42, 0x04, 0x2E, 0x00);  // mov word ptr [edx+eax*2+4],2Eh (".")
		a.Raw(0x8D, 0x04, 0x24);                          // lea eax,[esp]
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi
		a.Call(TextWidth);
		a.Raw(0x83, 0xF8, 0x40);                          // cmp eax,64
		a.J8(0x76, "short");                              // jbe short
		a.Raw(0x83, 0x7C, 0x24, 0x0C, 0x00);              // cmp dword ptr [esp+0Ch],0
		a.J8(0x74, "short");                              // je short                ("..." alone)
		a.Raw(0x8D, 0x0C, 0x24);                          // lea ecx,[esp]
		a.Call(WideFree);
		a.Raw(0x8B, 0x44, 0x24, 0x0C);                    // mov eax,[esp+0Ch]
		a.Raw(0x48);                                      // dec eax
		a.J8(0xEB, "try");                                // jmp try
		a.Mark("short");
		a.Raw(0x6A, 0x00);                                // push 0                  (the current state only)
		a.Raw(0x8D, 0x44, 0x24, 0x04);                    // lea eax,[esp+4]
		a.Raw(0x50);                                      // push eax                (the short name)
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi
		a.Call(SetText);
		a.Raw(0x8D, 0x0C, 0x24);                          // lea ecx,[esp]
		a.Call(WideFree);
		a.J8(0xEB, "out");                                // jmp out
		a.Mark("whole");
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0x53);                                      // push ebx                (the name)
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi
		a.Call(SetText);
		a.Mark("out");
		a.Raw(0x83, 0xC4, 0x10);                          // add esp,10h
		a.Raw(0x61);                                      // popad
		a.Raw(0xC2, 0x0C, 0x00);                          // ret 0Ch
		a.Resolve();
		return at;
	}

	static uint EmitHudFlagsRow(Asm a, uint hudFlagName) {
		// ebx = our display's component, esi = &group: the shown members in one row in turn order, left to right and
		// centred like the layout's five (its 392 px wide component, 64 px flags, the middle one at x 164): member m at
		// x 200 - 36n + 72m, y 2 (n = shown), through the component's MoveTo (vt+14h, &{float x, y} on screen; it keeps
		// the offset to its parent) from the display's Position (vt+18h, the same frame). String s's component (+7s in
		// HudSlotNames) holds member m = sigma(s) (HudGroupFlags: 0 and L swapped, L = HudVa+28h). Colour (normal_t0)
		// while that member plays, grey (set_greyscale_t0) once its ended bit is set; the layout greys every slot but
		// flag_3 ({1, 0.4}: the shader's grey blend and opacity, ps set_greyscale_pixel: lerp to luminance by v2.x, alpha
		// times v2.y). Under each flag its player's name (HudFlagName) in the name line's text colour; the name line
		// itself (the lead's "clan (player)") is emptied, not hidden: the countdown dy_timer is its child. The glow ring
		// (a sibling drawn just before flag_3, at the layout's -2 / -2 from it) goes behind slot L, which is flag_3: this
		// PC's own clan; hidden when that clan isn't shown. It is no ring but two filled 68 px discs (colour_picker_circle
		// .tga: the ring gold, its child orange at 75% and hidden by the layout), seen only as the 2 px around an opaque
		// flag; once that clan has ended, the child becomes a shown 64 px disc in HudCoverColour right behind the flag, so
		// the faded flag looks whitened instead of gold-filled and the gold stays a ring. Changes every register but ebx
		// and esi.
		// Frame: +00 the name, +0Ch the technique (engine strings), +18h the position, +20h zero shader params, +30h n,
		// +34h member 0's x offset, +38h the child, +3Ch the params used, +40h max(L, 0), +44h L, +48h the names' colour
		uint at = a.Here;
		a.Raw(0x83, 0xEC, 0x4C);                          // sub esp,4Ch
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		foreach (byte s in new byte[] { 0x20, 0x24, 0x28, 0x2C })
			a.Raw(0x89, 0x44, 0x24, s);                   // mov [esp+s],eax         (zero params)
		EmitGroupPtr(a, 0, HudVa);                        // eax = &hud
		a.Raw(0x8B, 0x40, 0x28);                          // mov eax,[eax+28h]       (L)
		a.Raw(0x89, 0x44, 0x24, 0x44);                    // mov [esp+44h],eax
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x79, "swap");                               // jns swap
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Mark("swap");
		a.Raw(0x89, 0x44, 0x24, 0x40);                    // mov [esp+40h],eax       (max(L, 0))
		a.Raw(0x8B, 0x06);                                // mov eax,[esi]           (count)
		a.Raw(0x83, 0xF8, 0x05);                          // cmp eax,5
		a.J8(0x76, "n");                                  // jbe n
		a.Raw(0xB8, 0x05, 0x00, 0x00, 0x00);              // mov eax,5               (the layout's slots)
		a.Mark("n");
		a.Raw(0x89, 0x44, 0x24, 0x30);                    // mov [esp+30h],eax       (n)
		a.Raw(0x6B, 0xC0, 0x24);                          // imul eax,eax,36
		a.Raw(0xB9, 0xC8, 0x00, 0x00, 0x00);              // mov ecx,200
		a.Raw(0x2B, 0xC8);                                // sub ecx,eax
		a.Raw(0x89, 0x4C, 0x24, 0x34);                    // mov [esp+34h],ecx       (member 0's x)
		// the name line: its colour for the names (the layout's 0xFF000000 if it's missing), its text emptied
		a.Raw(0xC7, 0x44, 0x24, 0x48, 0x00, 0x00, 0x00, 0xFF); // mov dword ptr [esp+48h],0FF000000h
		HudPtr(a, 0, HudNameLine);                        // eax = "dy_name"
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8D, 0x4C, 0x24, 0x04);                    // lea ecx,[esp+4]         (the name)
		a.Call(StrFromC);
		a.Raw(0x8D, 0x04, 0x24);                          // lea eax,[esp]
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0xCB);                                // mov ecx,ebx             (the display)
		a.Call(FindChild);
		a.Raw(0x8B, 0xF8);                                // mov edi,eax             (the name line)
		a.Raw(0x8D, 0x0C, 0x24);                          // lea ecx,[esp]
		a.Call(StrFree);
		a.Raw(0x85, 0xFF);                                // test edi,edi
		a.J8(0x74, "rows");                               // jz rows
		a.Raw(0x8B, 0x87, 0xB8, 0x00, 0x00, 0x00);        // mov eax,[edi+0B8h]      (its current state)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "rows");                               // jz rows
		a.Raw(0x8B, 0x80, 0xDC, 0x00, 0x00, 0x00);        // mov eax,[eax+0DCh]      (its text colour)
		a.Raw(0x89, 0x44, 0x24, 0x48);                    // mov [esp+48h],eax
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Raw(0x89, 0x04, 0x24);                          // mov [esp],eax           (length 0)
		a.Raw(0x50);                                      // push eax
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8D, 0x4C, 0x24, 0x08);                    // lea ecx,[esp+8]
		a.Call(WideFromRange);                            // an empty wide string
		a.Raw(0x6A, 0x00);                                // push 0                  (the current state only)
		a.Raw(0x8D, 0x44, 0x24, 0x04);                    // lea eax,[esp+4]
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi
		a.Call(SetText);
		a.Raw(0x8D, 0x0C, 0x24);                          // lea ecx,[esp]
		a.Call(WideFree);
		a.Mark("rows");
		a.Raw(0x33, 0xED);                                // xor ebp,ebp             (s)
		a.Mark("slot");
		a.Raw(0x8B, 0xFD);                                // mov edi,ebp             (m = sigma(s))
		a.Raw(0x3B, 0x6C, 0x24, 0x40);                    // cmp ebp,[esp+40h]
		a.J8(0x75, "notL");                               // jne notL
		a.Raw(0x33, 0xFF);                                // xor edi,edi             (sigma(L) = 0)
		a.Mark("notL");
		a.Raw(0x85, 0xED);                                // test ebp,ebp
		a.J8(0x75, "m");                                  // jnz m
		a.Raw(0x8B, 0x7C, 0x24, 0x40);                    // mov edi,[esp+40h]       (sigma(0) = max(L, 0))
		a.Mark("m");
		HudPtr(a, 0, HudSlotNames);                       // eax = the component names
		a.Raw(0x8D, 0x04, 0xE8);                          // lea eax,[eax+ebp*8]
		a.Raw(0x2B, 0xC5);                                // sub eax,ebp             (string s's: +7s)
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8D, 0x4C, 0x24, 0x04);                    // lea ecx,[esp+4]         (the name)
		a.Call(StrFromC);
		a.Raw(0x8D, 0x04, 0x24);                          // lea eax,[esp]
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0xCB);                                // mov ecx,ebx             (the display)
		a.Call(FindChild);
		a.Raw(0x89, 0x44, 0x24, 0x38);                    // mov [esp+38h],eax       (the flag)
		a.Raw(0x8D, 0x0C, 0x24);                          // lea ecx,[esp]
		a.Call(StrFree);
		a.Raw(0x8B, 0x4C, 0x24, 0x38);                    // mov ecx,[esp+38h]
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J32("next", 0x0F, 0x84);                        // jz next
		a.Raw(0x8D, 0x44, 0x24, 0x18);                    // lea eax,[esp+18h]
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0xCB);                                // mov ecx,ebx
		a.Raw(0x8B, 0x01);                                // mov eax,[ecx]
		a.Raw(0xFF, 0x50, 0x18);                          // call dword ptr [eax+18h] (the display's Position)
		a.Raw(0x6B, 0xC7, 0x48);                          // imul eax,edi,72
		a.Raw(0x03, 0x44, 0x24, 0x34);                    // add eax,[esp+34h]       (member m's x offset)
		a.Raw(0xF3, 0x0F, 0x2A, 0xC0);                    // cvtsi2ss xmm0,eax
		a.Raw(0xF3, 0x0F, 0x58, 0x44, 0x24, 0x18);        // addss xmm0,dword ptr [esp+18h]
		a.Raw(0xF3, 0x0F, 0x11, 0x44, 0x24, 0x18);        // movss dword ptr [esp+18h],xmm0 (x)
		a.Raw(0xB8, 0x02, 0x00, 0x00, 0x00);              // mov eax,2
		a.Raw(0xF3, 0x0F, 0x2A, 0xC0);                    // cvtsi2ss xmm0,eax
		a.Raw(0xF3, 0x0F, 0x58, 0x44, 0x24, 0x1C);        // addss xmm0,dword ptr [esp+1Ch]
		a.Raw(0xF3, 0x0F, 0x11, 0x44, 0x24, 0x1C);        // movss dword ptr [esp+1Ch],xmm0 (y)
		a.Raw(0x8B, 0x4C, 0x24, 0x38);                    // mov ecx,[esp+38h]       (the flag)
		a.Raw(0x8D, 0x44, 0x24, 0x18);                    // lea eax,[esp+18h]
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0x01);                                // mov eax,[ecx]
		a.Raw(0xFF, 0x50, 0x14);                          // call dword ptr [eax+14h] (its MoveTo)
		a.Raw(0x8D, 0x54, 0x24, 0x20);                    // lea edx,[esp+20h]       (zero params)
		EmitGroupPtr(a, 0, NormalTechnique);              // eax = "normal_t0"
		a.Raw(0x8B, 0x4E, 0x04);                          // mov ecx,[esi+4]         (ended)
		a.Raw(0x0F, 0xA3, 0xF9);                          // bt ecx,edi
		a.J8(0x73, "shade");                              // jnc shade               (still plays)
		EmitGroupPtr(a, 0, GreyTechnique);                // eax = "set_greyscale_t0"
		EmitGroupPtr(a, 2, GreyParams);                   // edx = {1.0, 0.4, 0, 0}
		a.Mark("shade");
		a.Raw(0x89, 0x54, 0x24, 0x3C);                    // mov [esp+3Ch],edx
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8D, 0x4C, 0x24, 0x10);                    // lea ecx,[esp+10h]       (the technique)
		a.Call(StrFromC);
		a.Raw(0x6A, 0x00);                                // push 0                  (not the texts)
		a.Raw(0xFF, 0x74, 0x24, 0x40);                    // push dword ptr [esp+40h] (the params)
		a.Raw(0x8D, 0x44, 0x24, 0x14);                    // lea eax,[esp+14h]
		a.Raw(0x50);                                      // push eax                (&the technique)
		a.Raw(0xFF, 0x74, 0x24, 0x44);                    // push dword ptr [esp+44h] (the flag)
		a.Call(SetShader);
		a.Raw(0x83, 0xC4, 0x10);                          // add esp,10h
		a.Raw(0x8D, 0x4C, 0x24, 0x0C);                    // lea ecx,[esp+0Ch]
		a.Call(StrFree);
		a.Raw(0xFF, 0x74, 0x24, 0x48);                    // push dword ptr [esp+48h] (the colour)
		a.Raw(0xFF, 0x74, 0xBE, 0x34);                    // push dword ptr [esi+edi*4+34h] (members[m])
		a.Raw(0xFF, 0x74, 0x24, 0x40);                    // push dword ptr [esp+40h] (the flag)
		a.Call(hudFlagName);
		a.Mark("next");
		a.Raw(0x45);                                      // inc ebp
		a.Raw(0x3B, 0x6C, 0x24, 0x30);                    // cmp ebp,[esp+30h]
		a.J32("slot", 0x0F, 0x82);                        // jb slot
		// the glow ring: the layout has two components of that name, the ring (the display's child) and one inside it;
		// the name lookup may give either, so go up to the display's child
		EmitGroupPtr(a, 0, GlowName);                     // eax = "glow"
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8D, 0x4C, 0x24, 0x04);                    // lea ecx,[esp+4]
		a.Call(StrFromC);
		a.Raw(0x8D, 0x04, 0x24);                          // lea eax,[esp]
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0xCB);                                // mov ecx,ebx
		a.Call(FindChild);
		a.Raw(0x89, 0x44, 0x24, 0x38);                    // mov [esp+38h],eax
		a.Raw(0x8D, 0x0C, 0x24);                          // lea ecx,[esp]
		a.Call(StrFree);
		a.Raw(0x8B, 0x4C, 0x24, 0x38);                    // mov ecx,[esp+38h]
		a.Mark("up");
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J32("done", 0x0F, 0x84);                        // jz done
		a.Raw(0x8B, 0x81, 0x94, 0x00, 0x00, 0x00);        // mov eax,[ecx+94h]       (its parent)
		a.Raw(0x3B, 0xC3);                                // cmp eax,ebx
		a.J8(0x74, "ring");                               // je ring
		a.Raw(0x8B, 0xC8);                                // mov ecx,eax
		a.J8(0xEB, "up");                                 // jmp up
		a.Mark("ring");
		a.Raw(0x89, 0x4C, 0x24, 0x38);                    // mov [esp+38h],ecx       (the ring)
		a.Raw(0x83, 0x7C, 0x24, 0x44, 0x00);              // cmp dword ptr [esp+44h],0
		a.J32("hide", 0x0F, 0x8C);                        // jl hide                 (this PC's clan isn't shown)
		a.Raw(0x8D, 0x44, 0x24, 0x18);                    // lea eax,[esp+18h]
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0xCB);                                // mov ecx,ebx
		a.Raw(0x8B, 0x01);                                // mov eax,[ecx]
		a.Raw(0xFF, 0x50, 0x18);                          // call dword ptr [eax+18h] (the display's Position)
		a.Raw(0x6B, 0x44, 0x24, 0x44, 0x48);              // imul eax,dword ptr [esp+44h],72
		a.Raw(0x03, 0x44, 0x24, 0x34);                    // add eax,[esp+34h]       (member L's x offset)
		a.Raw(0x83, 0xC0, 0xFE);                          // add eax,-2              (the ring's own)
		a.Raw(0xF3, 0x0F, 0x2A, 0xC0);                    // cvtsi2ss xmm0,eax
		a.Raw(0xF3, 0x0F, 0x58, 0x44, 0x24, 0x18);        // addss xmm0,dword ptr [esp+18h]
		a.Raw(0xF3, 0x0F, 0x11, 0x44, 0x24, 0x18);        // movss dword ptr [esp+18h],xmm0 (x; y as the display's, layout y 0)
		a.Raw(0x8B, 0x4C, 0x24, 0x38);                    // mov ecx,[esp+38h]       (the ring)
		a.Raw(0x8D, 0x44, 0x24, 0x18);                    // lea eax,[esp+18h]
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0x01);                                // mov eax,[ecx]
		a.Raw(0xFF, 0x50, 0x14);                          // call dword ptr [eax+14h] (its MoveTo)
		a.Raw(0x8B, 0x4C, 0x24, 0x38);                    // mov ecx,[esp+38h]
		a.Raw(0x6A, 0x01);                                // push 1
		a.Call(SetVisible);                               // the ring shown
		// once this PC's clan has ended (its flag faded): the inner disc, the ring's only child, becomes the cover
		a.Raw(0x8B, 0x44, 0x24, 0x44);                    // mov eax,[esp+44h]       (L)
		a.Raw(0x8B, 0x4E, 0x04);                          // mov ecx,[esi+4]         (ended)
		a.Raw(0x0F, 0xA3, 0xC1);                          // bt ecx,eax
		a.J8(0x73, "done");                               // jnc done                (still plays)
		a.Raw(0x8B, 0x4C, 0x24, 0x38);                    // mov ecx,[esp+38h]       (the ring)
		a.Raw(0x83, 0xB9, 0x9C, 0x00, 0x00, 0x00, 0x00);  // cmp dword ptr [ecx+9Ch],0 (its children)
		a.J8(0x74, "done");                               // je done
		a.Raw(0x8B, 0x81, 0xA0, 0x00, 0x00, 0x00);        // mov eax,[ecx+0A0h]
		a.Raw(0x8B, 0x38);                                // mov edi,[eax]           (the inner disc)
		a.Raw(0x6A, 0x40);                                // push 64                 (h)
		a.Raw(0x6A, 0x40);                                // push 64                 (w)
		a.Raw(0x6A, 0x02);                                // push 2                  (y)
		a.Raw(0x6A, 0x02);                                // push 2                  (x: the flag's square in the ring)
		a.Raw(0x6A, 0x00);                                // push 0                  (its image)
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi
		a.Call(ImageMetrics);
		a.Raw(0x68);                                      // push HudCoverColour
		a.Bytes.AddRange(BitConverter.GetBytes(HudCoverColour));
		a.Raw(0x54);                                      // push esp                (&the colour)
		a.Raw(0x6A, 0x00);                                // push 0                  (its image)
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi
		a.Call(ImageColour);
		a.Raw(0x83, 0xC4, 0x04);                          // add esp,4
		a.Raw(0x6A, 0x01);                                // push 1
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi
		a.Call(SetVisible);                               // shown: the layout hides it (its visible byte is 0)
		a.J8(0xEB, "done");                               // jmp done
		a.Mark("hide");
		a.Raw(0x6A, 0x00);                                // push 0                  (ecx = the ring)
		a.Call(SetVisible);                               // the ring hidden
		a.Mark("done");
		a.Raw(0x83, 0xC4, 0x4C);                          // add esp,4Ch
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitHudFlagsShade(Asm a, uint hudFlagsRow) {
		// jumped to from 11076A70, the entry of TemplateAiTurns' per-frame update FUN_11076a70 (thiscall(cb; int) ret 4:
		// the strip's countdown dy_timer, shown while byte [cb+34h], which its Lua Initialise sets in MP for a human
		// current clan). While HudVa holds our display for the current ui and the group runs: when the display, the
		// ended bits or the generation changed since last time, HudFlagsRow (only then: it makes engine strings); on
		// the lead's PC no countdown here, the HUD has its own (end_turn_timer, local == current). Only one ai_turns
		// exists at a time (CreateEndTurnFlagsDisplay closes the old one) and every vanilla build makes HudVa forget
		// ours, so the one updating now is ours.
		// entry: ecx = cb ([cb+4] = its component), [esp+4] = the update's argument; replays "sub esp,24h / mov
		// eax,[esp+28h]" and resumes at 11076A77
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad
		a.Raw(0x8B, 0xE9);                                // mov ebp,ecx             (cb)
		EmitGroupPtr(a, 6, GroupVa);                      // esi = &group
		EmitGroupPtr(a, 7, HudVa);                        // edi = &hud
		a.Raw(0x8B, 0x07);                                // mov eax,[edi]           (ui ours was built for)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "out");                                // jz out
		EmitGroupPtr(a, 2, CampaignUiGlobal);             // edx = &ui global
		a.Raw(0x3B, 0x02);                                // cmp eax,[edx]
		a.J8(0x75, "out");                                // jne out
		a.Raw(0x83, 0x3E, 0x02);                          // cmp dword ptr [esi],2
		a.J8(0x72, "out");                                // jb out
		a.Raw(0x8B, 0x80, 0x98, 0x0A, 0x00, 0x00);        // mov eax,[eax+0A98h]     (model)
		a.Raw(0x8B, 0x80, 0xB0, 0x00, 0x00, 0x00);        // mov eax,[eax+0B0h]      (local)
		a.Raw(0x3B, 0x46, 0x34);                          // cmp eax,[esi+34h]       (the lead)
		a.J8(0x75, "member");                             // jne member
		a.Raw(0xC6, 0x45, 0x34, 0x00);                    // mov byte ptr [ebp+34h],0 (no second countdown)
		a.Mark("member");
		a.Raw(0x8B, 0x5D, 0x04);                          // mov ebx,[ebp+4]         (the display)
		a.Raw(0x8B, 0x46, 0x04);                          // mov eax,[esi+4]         (ended)
		a.Raw(0x3B, 0x5F, 0x1C);                          // cmp ebx,[edi+1Ch]
		a.J8(0x75, "apply");                              // jne apply
		a.Raw(0x3B, 0x47, 0x20);                          // cmp eax,[edi+20h]
		a.J8(0x75, "apply");                              // jne apply
		a.Raw(0x8B, 0x4F, 0x18);                          // mov ecx,[edi+18h]
		a.Raw(0x3B, 0x4F, 0x24);                          // cmp ecx,[edi+24h]
		a.J8(0x74, "out");                                // je out                  (nothing changed)
		a.Mark("apply");
		a.Raw(0x89, 0x5F, 0x1C);                          // mov [edi+1Ch],ebx
		a.Raw(0x89, 0x47, 0x20);                          // mov [edi+20h],eax
		a.Raw(0x8B, 0x4F, 0x18);                          // mov ecx,[edi+18h]
		a.Raw(0x89, 0x4F, 0x24);                          // mov [edi+24h],ecx
		a.Call(hudFlagsRow);
		a.Mark("out");
		a.Raw(0x61);                                      // popad
		a.Raw(0x83, 0xEC, 0x24);                          // sub esp,24h             (replaced)
		a.Raw(0x8B, 0x44, 0x24, 0x28);                    // mov eax,[esp+28h]       (replaced)
		a.Jmp(0x11076A77);
		a.Resolve();
		return at;
	}

	static void ApplyHudFlags(Asm s, uint log) {
		ReserveDataDword(HudLastDword);
		uint hudGroupFlags = Sym("HudGroupFlags", EmitHudGroupFlags(s, log));
		uint hudFlagsWrap = Sym("HudFlagsWrap", EmitHudFlagsWrap(s, hudGroupFlags));
		RedirectCall(0x1110C516, FlagsBuild, hudFlagsWrap);   // the campaign UI's constructor
		RedirectCall(0x11155F27, FlagsBuild, hudFlagsWrap);   // the transition's listener
		RedirectCall(0x11156B0C, FlagsBuild, hudFlagsWrap);   // the pending-battle listener
		RedirectCall(0x11155EFE, FlagsClose, Sym("HudForget", EmitHudForget(s, FlagsClose)));
		RedirectCall(0x1110ADBD, 0x10F88AE0, Sym("HudForget", EmitHudForget(s, 0x10F88AE0)));
		RedirectCall(0x111DA3B6, 0x1120A890, Sym("HudFlagsPoll", EmitHudFlagsPoll(s, hudGroupFlags)));
		uint hudFlagName = Sym("HudFlagName", EmitHudFlagName(s));
		uint hudFlagsRow = Sym("HudFlagsRow", EmitHudFlagsRow(s, hudFlagName));
		ExpectBytes(0x11076A70, 0x83, 0xEC, 0x24, 0x8B, 0x44, 0x24, 0x28);
		PutJmp(0x11076A70, Sym("HudFlagsShade", EmitHudFlagsShade(s, hudFlagsRow)), 7);
	}

	static void ApplyGroupTurns(Asm s, uint log) {
		ReserveDataDword(GroupLastDword);
		ReserveDataDword(LogOpenedVa);
		ReserveDataDword(LogCloseWaitVa);
		ReserveDataDword(PfLastDword);
		ReserveDataDword(SaveLastDword);
		ReserveDataDword(AttackLastDword);
		ReserveDataDword(HeldLastDword);
		uint groupSlot = Sym("GroupSlot", EmitGroupSlot(s));
		uint groupAllows = Sym("GroupAllows", EmitGroupAllows(s, groupSlot));   // also EqCurF: same arguments as FUN_105870b0(cur, f)
		uint neqCurF = Sym("NeqCurF", EmitNeqCurF(s, groupAllows));
		uint eqFCur = Sym("EqFCur", EmitEqFCur(s, groupAllows));
		uint moverAllowed = Sym("MoverAllowed", EmitMoverAllowed(s, groupAllows));
		uint actionAllowed = Sym("ActionAllowed", EmitActionAllowed(s, groupAllows));
		uint pfRestore = Sym("PfRestore", EmitPfRestore(s));
		uint pfFocusFor = Sym("PfFocusFor", EmitPfFocusFor(s, groupSlot, pfRestore));
		uint eqOwnerScratch = Sym("EqOwnerScratch", EmitEqOwnerScratch(s, eqFCur, pfFocusFor));
		uint scratchOwner = Sym("ScratchOwner", EmitScratchOwner(s));
		uint latchEq = Sym("LatchEq", EmitLatchEq(s, groupSlot, log));
		uint zeroGroup = Sym("ZeroGroup", EmitZeroGroup(s));
		uint groupBuild = Sym("GroupBuild", EmitGroupBuild(s, log));
		uint groupStart = Sym("GroupStart", EmitGroupStart(s, groupBuild, log));
		uint groupStartLoad = Sym("GroupStartLoad", EmitGroupStartLoad(s, groupStart, log));
		uint dilemmaRelease = Sym("DilemmaRelease", EmitDilemmaRelease(s, log));
		uint dilemmaDiscard = Sym("DilemmaDiscard", EmitDilemmaDiscard(s, log));
		uint groupTurnEnd = Sym("GroupTurnEnd", EmitGroupTurnEnd(s, dilemmaDiscard, log));
		uint pickerSkip = Sym("PickerSkip", EmitPickerSkip(s, log));
		uint newRound = Sym("NewRound", EmitNewRound(s, log));
		uint groupEndTurn = Sym("GroupEndTurn", EmitGroupEndTurn(s, groupSlot, log));
		uint factionAt = Sym("FactionAt", EmitFactionAt(s));
		uint groupRestore = Sym("GroupRestore", EmitGroupRestore(s, factionAt, log));
		uint groupTick = Sym("GroupTick", EmitGroupTick(s, groupEndTurn, groupBuild, groupRestore, dilemmaRelease, log));

		// campaign constructors FUN_106463e0 (edi = campaign) and FUN_10649180 (load, ebx = campaign)
		uint resetNew = Sym("CampaignReset", EmitCampaignReset(s, zeroGroup, 0x87, 0x00, 0x10646DD3, log, LogResetNew));
		uint resetLoad = Sym("CampaignReset", EmitCampaignReset(s, zeroGroup, 0x83, 0x01, 0x10649B3C, log, LogResetLoad));
		// the crash log (and the diagnostics build's exit catcher) is installed when the first campaign is built
		ReserveDataDword(CrashLogLastDword);
		uint crashLogInstall = EmitCrashLogRuntime(s, log);
		resetNew = Sym("CrashLogReset", EmitCrashLogReset(s, crashLogInstall, resetNew));
		resetLoad = Sym("CrashLogReset", EmitCrashLogReset(s, crashLogInstall, resetLoad));
		ExpectBytes(0x10646DCA, 0x66, 0xC7, 0x87, 0x1C, 0x15, 0x00, 0x00, 0x00, 0x00);
		PutJmp(0x10646DCA, resetNew, 9);
		ExpectBytes(0x10649B33, 0x66, 0xC7, 0x83, 0x1C, 0x15, 0x00, 0x00, 0x01, 0x00);
		PutJmp(0x10649B33, resetLoad, 9);
		// group start / end, picker
		ExpectBytes(0x10701DB0, 0x8B, 0x49, 0x2C, 0xE9, 0xD8, 0xB2, 0xEF, 0xFF);   // jmp to GroupStartPf: end of this method
		RedirectCall(0x10704313, FactionTurnStart, groupStartLoad);
		RedirectCall(0x106A5FD9, FactionTurnEnd, groupTurnEnd);
		ExpectBytes(0x106A603B, 0x80, 0xB8, 0x94, 0x08, 0x00, 0x00, 0x00, 0x74, 0x07);
		PutJmp(0x106A603B, pickerSkip, 9);
		ExpectBytes(0x106A609E, 0x33, 0xF6, 0x39, 0x77, 0x40);
		PutJmp(0x106A609E, newRound, 5);
		// end turn, latch, tick
		RedirectCall(0x10886507, CampaignEndTurn, groupEndTurn);
		RedirectCall(0x1070420A, CampaignEndTurn, groupEndTurn);
		RedirectCall(0x1088655A, IsEqual, latchEq);
		ExpectBytes(0x107041CA, 0x80, 0xBB, 0x5F, 0x15, 0x00, 0x00, 0x00, 0x74, 0x43);
		PutJmp(0x107041CA, groupTick, 9);
		// milestone 4: the group goes into every campaign save, after the scripts' SavingGame values, and comes back
		// at load (LoadGroup after LoadingGame, then GroupRestore in GroupTick's rebuild)
		RedirectCall(0x1066CCDC, EventDispatch, Sym("SaveGroup", EmitSaveGroup(s, log)));
		RedirectCall(0x106559A7, EventDispatch, Sym("LoadGroup", EmitLoadGroup(s)));
		// simulation guards
		RedirectCall(0x106AA5E8, IsNotEqual, neqCurF);      // FUN_106aa590 CanEndTurn core (proxy branch)
		RedirectCall(0x106AA5FE, IsNotEqual, neqCurF);      // FUN_106aa590 CanEndTurn core
		RedirectCall(0x106AA6AB, MoverFactionIs, moverAllowed);   // FUN_106aa660 character orders
		RedirectCall(0x106AA777, MoverFactionIs, moverAllowed);   // FUN_106aa730
		ExpectBytes(0x106AA89F, 0x8B, 0x86, 0x98, 0x14, 0x00, 0x00, 0x39, 0x78, 0x2C, 0x75, 0x13);
		PutJmp(0x106AA89F, actionAllowed, 11);              // FUN_106aa7e0
		RedirectCall(0x106E4F73, IsNotEqual, neqCurF);      // FUN_106e4f60 attacks
		RedirectCall(0x108FFE3B, IsEqual, eqOwnerScratch);  // FUN_108ffb80 update_positions
		RedirectCall(0x108FFEC8, CurrentOrProxy, scratchOwner);
		RedirectCall(0x108FFEF4, CurrentOrProxy, scratchOwner);
		RedirectCall(0x108FFF4A, CurrentOrProxy, scratchOwner);
		RedirectCall(0x106EC0E0, IsNotEqual, neqCurF);      // FUN_106ebf70 character-moved notifications
		RedirectCall(0x106C5A84, IsEqual, groupAllows);     // FUN_106c5a70
		RedirectCall(0x1069867B, IsNotEqual, neqCurF);      // FUN_10698630 disband allowed
		// End Turn UI: FUN_1111e830 accepts a member (also reached from the TurnTimeExpired time-out) and names the
		// local faction in CCQ_END_TURN instead of [world+2Ch]; TurnTimeExpired fires on every active member
		RedirectCall(0x1111E84F, IsEqual, groupAllows);
		ExpectBytes(0x1111E8BF, 0x8B, 0x41, 0x08, 0x8B, 0x80, 0x98, 0x14, 0x00, 0x00, 0x8B, 0x40, 0x2C);
		var localFaction = new byte[] { 0x8B, 0x81, 0xB0, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90 };   // mov eax,[ecx+0B0h] (ecx = model) / 6x nop
		PutBytes(0x1111E8BF, localFaction);
		RedirectCall(0x11155403, IsEqual, eqFCur);
		// Character orders UI: FUN_1118c060 decides which order a click on the map gives (the order type at +7Ch that
		// FUN_111943e0 sends, e.g. CCQ_CHARACTER_LOCOMOTE_TO); it gives "no order" unless FUN_105870b0(cur, [+80h])
		// with [+80h] = the local faction (set by the ctors FUN_11164590.., called from FUN_11129a30 with [model+B0h]).
		// Found in the first in-game test: a non-lead member couldn't move anything.
		RedirectCall(0x1118C09F, IsEqual, groupAllows);

		// Fix 3, the pathfinder set up per clan (see "the pathfinder set up per clan" above). Simulation: a member's
		// order (FUN_106aa660 passed), each movement step (EqOwnerScratch at 108FFE3B, above) and the re-issued move
		// of a stopped mover set it up for the member; after each command record, at the end of the movement update and
		// before the tick's commands it goes back to the turn's set-up.
		uint pfMoverAct = Sym("PfMoverAct", EmitPfMoverAct(s, pfFocusFor));
		ExpectBytes(0x106AA710, 0x5B, 0x5F, 0xB0, 0x01, 0x5E, 0xC2, 0x04, 0x00);
		PutJmp(0x106AA710, pfMoverAct, 8);
		RedirectCall(0x10900082, 0x107F94F0, Sym("PfFocusMover", EmitPfFocusMover(s, pfFocusFor)));
		RedirectCall(0x10900137, 0x107DF8C0, Sym("PfMovesDone", EmitPfMovesDone(s, pfRestore)));
		uint pfCommandDone = Sym("PfCommandDone", EmitPfCommandDone(s, pfRestore));
		ExpectBytes(0x108D2699, 0xFF, 0xD0, 0x83, 0xC4, 0x08);
		PutJmp(0x108D2699, pfCommandDone, 5);
		RedirectCall(0x10703F27, 0x108D2550, Sym("PfCommands", EmitPfCommands(s, pfRestore)));
		// UI: the hover FUN_1112b110 (cursor and path preview; from the map input handler FUN_1115aa70 and 111516B2) and
		// the click order FUN_11129a30 (its first instruction is relocated, so the call sites are redirected) run with
		// the pathfinder set up for the local member, then the kept set-up is rebuilt
		uint uiPfEnter = Sym("UiPfEnter", EmitUiPfEnter(s, groupSlot));
		uint uiPfLeave = Sym("UiPfLeave", EmitUiPfLeave(s));
		uint uiPfHover = Sym("UiPfHover", EmitUiPfWrap(s, 0x1112B110, 1, uiPfEnter, uiPfLeave));
		RedirectCall(0x1115AB26, 0x1112B110, uiPfHover);
		RedirectCall(0x111516B2, 0x1112B110, uiPfHover);
		uint uiPfClick = Sym("UiPfClick", EmitUiPfWrap(s, 0x11129A30, 3, uiPfEnter, uiPfLeave));
		RedirectCall(0x11160272, 0x11129A30, uiPfClick);
		RedirectCall(0x1114AE22, 0x11129A30, uiPfClick);
		// UI: the recruitment panel's refresh FUN_112517a0 (unit cards, their reasons, the queue) and the unit card's
		// own recruitable test in its animation (FUN_11232c00 -> FUN_107ea880) with the local member's set-up too
		ExpectBytes(0x112517A5, 0x83, 0xEC, 0x4C, 0x53, 0x55, 0x8B, 0xE9, 0x56);
		PutJmp(0x112517A5, Sym("UiPfRecruit", EmitUiPfRecruitPanel(s, uiPfEnter, uiPfLeave)), 8);
		RedirectCall(0x11232FB1, 0x107EA880, Sym("UiPfCardState", EmitUiPfWrap(s, 0x107EA880, 0, uiPfEnter, uiPfLeave)));
		// log only: MOVE in CCQ_CHARACTER_LOCOMOTE_TO, CLICK where the UI sends an order
		RedirectCall(0x10883DD0, 0x10903190, Sym("MoveLog", EmitMoveLog(s, groupAllows, log)));
		uint clickLog = Sym("ClickLog", EmitClickLog(s, log));   // its two call sites are at the end (ClickPfLog)

		// Fix 4 and milestone 2: Lua IsPlayersTurn is true for a member that hasn't ended while nothing is pending or
		// its own popup / negotiation is the pending action (so declaring war from the attack popup opens its diplomacy
		// panel and the panel releases the pending action), and false for the lead while another clan's negotiation,
		// dilemma or popup is pending
		uint foreignPending = Sym("ForeignPending", EmitForeignPending(s));
		uint ownActionTurn = Sym("OwnActionTurn", EmitOwnActionTurn(s, groupSlot, groupAllows, foreignPending));
		ExpectBytes(0x1114174C, 0x3B, 0x41, 0x2C, 0x0F, 0x94, 0xC1, 0x0F, 0xB6, 0xC9);
		PutJmp(0x1114174C, ownActionTurn, 9);

		// Milestone 2, UI gates for members: FUN_11122970 (the diplomacy button and the radar's clan list, agent
		// recruitment and its other UI callers), the save message and the Clan button, the unit panels' disband /
		// scupper buttons, CCQ_DEMAND_SURRENDER naming the local member, and one negotiation at a time (simulation and
		// the diplomacy panel)
		RedirectCall(0x11122988, IsEqual, eqFCur);
		uint localAsCur = Sym("LocalAsCurIfAllowed", EmitLocalAsCurIfAllowed(s, groupAllows));
		RedirectCall(0x11142F57, 0x11124580, localAsCur);
		RedirectCall(0x1122FF86, 0x11124580, localAsCur);
		uint unitPanelZF = Sym("UnitPanelZF", EmitUnitPanelZF(s, groupAllows));
		foreach (uint site in new uint[] { 0x112457A9, 0x1124ED39, 0x1125458A, 0x11254772 }) {
			ExpectBytes(site, 0x8B, 0x40, 0x2C, 0x3B, 0x81, 0xB0, 0x00, 0x00, 0x00);
			PutCall(site, unitPanelZF, 9);
		}
		// ... and their disband of a character only for this PC's own (a member disbanded another member's agents)
		uint disbandOwn = Sym("DisbandOwn", EmitDisbandOwn(s));
		foreach (uint site in new uint[] { 0x1125463B, 0x11245849, 0x11245B29, 0x111EDD85 })
			RedirectCall(site, DisbandAllowed, disbandOwn);
		uint demandActor = Sym("DemandActor", EmitDemandActor(s, groupAllows));
		RedirectCall(0x11143D98, CurrentOrProxyFn, demandActor);
		RedirectCall(0x111798B2, CurrentOrProxyFn, demandActor);
		RedirectCall(0x11152230, 0x1110E1B0, Sym("UiNegotiationGate", EmitUiNegotiationGate(s, groupSlot, foreignPending, log)));
		ExpectBytes(0x111D7230, 0x83, 0xEC, 0x54, 0x53, 0x56, 0x8B, 0xF1);
		PutJmp(0x111D7230, Sym("OpenNegotiationsGate", EmitOpenNegotiationsGate(s, groupSlot, foreignPending, log)), 7);

		// Fix 5: a member's turn start (new units walking to their general, character resets) runs with the member's
		// pathfinder set-up; the group start ends with the turn's set-up again
		RedirectCall(0x105FD550, PfTurnFocus, Sym("PfTurnStart", EmitPfTurnStart(s, pfFocusFor)));
		PutJmp(0x10701DB0, Sym("GroupStartPf", EmitGroupStartPf(s, groupStart, pfRestore)), 8);

		// Log only: pending battles (created, state changes, pre-battle votes received) for the AI-attack question
		uint battleNewLog = Sym("BattleNewLog", EmitBattleNewLog(s, log));
		RedirectCall(0x106EA3B9, 0x105E6DC0, battleNewLog);
		RedirectCall(0x106EA603, 0x105E6DC0, battleNewLog);
		ExpectBytes(0x1057FCA0, 0x8B, 0x44, 0x24, 0x04, 0x56, 0x8B, 0xF1);
		PutJmp(0x1057FCA0, Sym("BattleStateLog", EmitBattleStateLog(s, log)), 5);
		RedirectCall(0x1088A5DD, 0x106FE6C0, Sym("BattleReadyLog", EmitBattleReadyLog(s, log)));

		// Build 0.23: a member's retreat from a siege sees the map as that member (RetreatView; back at state 10 in
		// BattleStateLog above)
		RedirectCall(0x10605176, 0x105C4C20, Sym("RetreatView", EmitRetreatView(s, groupSlot, 0x105C4C20, log)));

		// Fix 6: the members' orders left from the turn (queued moves) move on during the lead's end of turn, as vanilla
		// does for the current faction's
		RedirectCall(0x106B4088, FactionResumeOrder, Sym("EndMoves", EmitEndMoves(s, pfFocusFor, pfRestore, log)));

		// Milestone 3: after a battle the members' interrupted moves carry on too, not only the current faction's
		RedirectCall(0x10607876, CurrentOrProxy, Sym("ResumeMembers", EmitResumeMembers(s, pfFocusFor, pfRestore, log)));

		// An attack on an army that moved away since the order (members at war in one shared turn): no battle
		RedirectCall(0x10883846, AttackPlan, Sym("AttackRecord", EmitAttackRecord(s)));
		RedirectCall(0x108A7986, BattleStart, Sym("AttackCheck", EmitAttackCheck(s, log)));

		// Log only: which set-up the pathfinder had when a member was asked for military access it already had, and
		// where a war declaration between humans stalls (pending actions, negotiations, wars, attack orders)
		ReserveDataDword(PfBuiltForVa);
		ExpectBytes(0x1081A7E0, 0x83, 0xEC, 0x10, 0x53, 0x8B, 0xD9);
		PutJmp(0x1081A7E0, Sym("PfBuiltFor", EmitPfBuiltFor(s)), 6);
		uint accessLog = Sym("AccessLog", EmitAccessLog(s, log));
		RedirectCall(0x108746B1, 0x107A2BF0, accessLog);
		RedirectCall(0x108745E1, 0x107A2BF0, accessLog);
		uint clickPfLog = Sym("ClickPfLog", EmitClickPfLog(s, clickLog, log));
		RedirectCall(0x11129E27, 0x111943E0, clickPfLog);
		RedirectCall(0x1115199D, 0x111943E0, clickPfLog);
		ExpectBytes(0x105EA330, 0x56, 0x8B, 0xF1, 0x8B, 0x4C, 0x24, 0x08);
		PutJmp(0x105EA330, Sym("PendingPushLog", EmitPendingPushLog(s, log)), 7);
		ExpectBytes(0x105B60E0, 0x56, 0x8B, 0xF1, 0x57, 0x8B, 0x3E);
		PutJmp(0x105B60E0, Sym("PendingPopLog", EmitPendingPopLog(s, log)), 6);
		// Build 0.25: a popup's held order (a member's move or landing after Declare war) is re-checked with the
		// pathfinder set up for its own clan, not the lead's
		ExpectBytes(0x105B60F1, 0x8B, 0x07, 0xFF, 0x50, 0x04);
		PutCall(0x105B60F1, Sym("PopApply", EmitPopApply(s, pfFocusFor, pfRestore)), 5);
		uint negotiationLog = Sym("NegotiationLog", EmitNegotiationLog(s, log));
		RedirectCall(0x10884342, 0x10692D90, Sym("NegotiationGate", EmitNegotiationGate(s, groupSlot, foreignPending, negotiationLog, log)));
		RedirectCall(0x108840E2, 0x107A4BD0, Sym("WarLog", EmitWarLog(s, log)));
		RedirectCall(0x1088381B, AttackAllowed, Sym("AttackLog", EmitAttackLog(s, log)));

		// Log only: who sends the event messages and what their check says (a member's messages during the AI turns)
		ExpectBytes(0x1104EBC0, 0xE9, 0x3B, 0xE4, 0x06, 0x00);   // jmp FUN_110bd000
		PutJmp(0x1104EBC0, Sym("MessageLog", EmitMessageLog(s, log)), 5);

		// UI only: the clans of a shared turn at the top of the screen, on every PC, grey once they have ended
		ApplyHudFlags(s, log);

		// Build 0.26: every member gets its campaign events (missions, incidents, dilemmas such as the foreign
		// military missions), and a dilemma that comes while another choice is open waits instead of being dropped
		ExpectBytes(CdirTaskAt, 0x81, 0xEC, 0x18, 0x01, 0x00, 0x00);
		PutJmp(CdirTaskAt, Sym("CdirMembers", EmitCdirMembers(s, log)), 6);
		ExpectBytes(DilemmaIssueAt, 0x83, 0xEC, 0x08, 0x56, 0x8B, 0xF1);
		PutJmp(DilemmaIssueAt, Sym("DilemmaHold", EmitDilemmaHold(s, groupSlot, log)), 6);
	}

	// ---- campaign events for members (build 0.26) -----------------------------------------------------------------
	// The campaign director (the cdir_events_* tables) gives human clans their missions, incidents and dilemmas (e.g.
	// FOTS's foreign military missions d_bos_treaty_*: CND_TECHNOLOGY_RESEARCHED, CND_BUILDING_LEVEL, ...). The CAI
	// interface [campaign+14B4h] (FUN_1099ae90: +0 campaign, +4 the planner, whose +84h is the interface again, +30h
	// the selector, +34h the events manager) has one current CAI faction at +1Ch (+164h = its campaign faction), set
	// by the transition's FUN_10a18780 for [world+2Ch]. Its per-turn task FUN_109ee790 runs for that faction only, and
	// only if it is human (FUN_10a0f3a0): FUN_10a02280 adds new events to the faction's store (cooldown and chance per
	// faction, FUN_10a34c00), FUN_109f85d0 hands back the first one due (its turn reached, not yet issued: one per
	// turn), and a child task issues it: FUN_10a117d0 mission, FUN_10a11600 dilemma, FUN_10a11720 incident, each
	// marking the record issued (FUN_10a115d0: +16Ch). In a shared turn only the lead got any. CdirMembers does the same
	// for every other member right before the lead's (CAI faction switched for the calls, so the store, cooldowns and
	// chances are the member's own; simulation, same order on every PC) and issues the due event at once.
	// A dilemma is a pending action (node 115FD168, FUN_10575110: +8 the faction, +0Ch a copy of the issue data).
	// FUN_105cbee0(faction; &data) drops it while any other pending action is queued or a battle runs (state not 0 or
	// 10), and the record stays issued: a member's (CdirMembers, its turn start in GroupStart) was lost whenever the
	// lead's came first. DilemmaHold queues a group member's instead and DilemmaRelease (GroupTick, phase 1) pushes it
	// once nothing is pending, so one choice is open at a time: CCQ_MAKE_DILEMMA_CHOICE (FUN_108888e0) answers the head
	// whoever sends it. The panel opens on the PC of the dilemma's clan (the channel [campaign+C1Ch], the campaign UI's
	// listener 11155950 -> FUN_110bcd30 when [f] == local), and its choice (FUN_111f54f0) has no turn check.
	const uint CdirTaskAt = 0x109EE790;        // FUN_109ee790 entry: sub esp,118h (6 bytes)
	const uint CdirTaskResume = 0x109EE796;
	const uint CaiFactionOf = 0x10A09EE0;      // thiscall([[[cai+4]]->vt+28h()+88h]; faction) ret 4 -> eax = its CAI faction, 0 if none
	const uint CdirGenerate = 0x10A02280;      // thiscall([cai+34h]; CAI faction) ret 4
	const uint CdirDue = 0x109F85D0;           // thiscall([cai+30h]; CAI faction, &mission, &dilemma, &incident) ret 10h -> al
	const uint CdirMission = 0x10A117D0;       // thiscall(cai; record) ret 4
	const uint CdirDilemma = 0x10A11600;       // thiscall(cai; record) ret 4: FUN_105cbee0 for the record's faction
	const uint CdirIncident = 0x10A11720;      // thiscall(cai; record) ret 4
	const uint DilemmaIssueAt = 0x105CBEE0;    // FUN_105cbee0 entry: sub esp,8 / push esi / mov esi,ecx (6 bytes)
	const uint DilemmaIssueResume = 0x105CBEE6;
	const uint FactionStat = 0x105C6E60;       // thiscall(faction; index, add) ret 8: a human's counter [f+8DCh+4*index]
	const uint OperatorNew = 0x100F7440;       // cdecl(size) -> eax
	const uint DilemmaNode = 0x10575110;       // thiscall(node; faction, &data) ret 8 -> eax = node (1F8h bytes)
	const uint PendingPush = 0x105EA330;       // thiscall([campaign+14A8h]; node) ret 4
	const uint HeldVa = DesyncLogLastDword + 4;   // +00 count, +04 nodes[HeldSlots]: held dilemmas, first in, first out
	const int HeldSlots = 8;
	const uint HeldLastDword = HeldVa + HeldSlots * 4;

	static uint EmitCdirMembers(Asm a, uint log) {
		// FUN_109ee790 (the CAI's per-turn events task, thiscall(task; object) ret 4), replaces "sub esp,118h" at its
		// entry (6 bytes). entry: ecx = the task, [esp+4] = the object whose vt+38h gives the planner. While a group runs
		// and the task runs for the lead (the CAI's current faction is the lead), every other member still played by a
		// human gets its events first: CAI faction switched, FUN_10a02280, FUN_109f85d0, the due event issued, CAI
		// faction back; then the lead's as vanilla. Every register is kept.
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad                  (the object at [esp+24h])
		EmitGroupPtr(a, 7, GroupVa);                      // edi = &group
		a.Raw(0x83, 0x3F, 0x02);                          // cmp dword ptr [edi],2
		a.J32("out", 0x0F, 0x82);                         // jb out                  (no group: vanilla)
		a.Raw(0x8B, 0x4C, 0x24, 0x24);                    // mov ecx,[esp+24h]
		a.Raw(0x8B, 0x01);                                // mov eax,[ecx]
		a.Raw(0xFF, 0x50, 0x38);                          // call [eax+38h]          (the planner)
		a.Raw(0x8B, 0xB0, 0x84, 0x00, 0x00, 0x00);        // mov esi,[eax+84h]       (the CAI interface, FUN_104693c0)
		a.Raw(0x85, 0xF6);                                // test esi,esi
		a.J32("out", 0x0F, 0x84);                         // jz out
		a.Raw(0x8B, 0x06);                                // mov eax,[esi]           (campaign)
		a.Raw(0x8B, 0x80, 0x98, 0x14, 0x00, 0x00);        // mov eax,[eax+1498h]     (world)
		a.Raw(0x8B, 0x40, 0x2C);                          // mov eax,[eax+2Ch]       (current faction)
		a.Raw(0x3B, 0x47, 0x34);                          // cmp eax,[edi+34h]
		a.J32("out", 0x0F, 0x85);                         // jne out                 (not the lead's turn)
		a.Raw(0x8B, 0x4E, 0x1C);                          // mov ecx,[esi+1Ch]       (the CAI's current faction)
		a.Raw(0x85, 0xC9);                                // test ecx,ecx
		a.J32("out", 0x0F, 0x84);                         // jz out
		a.Raw(0x3B, 0x81, 0x64, 0x01, 0x00, 0x00);        // cmp eax,[ecx+164h]      (its campaign faction)
		a.J32("out", 0x0F, 0x85);                         // jne out
		a.Raw(0xBD, 0x01, 0x00, 0x00, 0x00);              // mov ebp,1               (slot)
		a.Mark("member");
		a.Raw(0x3B, 0x2F);                                // cmp ebp,[edi]
		a.J32("out", 0x0F, 0x83);                         // jae out
		a.Raw(0x8B, 0x5C, 0xAF, 0x34);                    // mov ebx,[edi+ebp*4+34h]
		a.Raw(0x80, 0xBB, 0xA0, 0x06, 0x00, 0x00, 0x00);  // cmp byte ptr [ebx+6A0h],0 (human: the task serves humans only)
		a.J32("next", 0x0F, 0x84);                        // je next
		a.Raw(0x8B, 0x4E, 0x04);                          // mov ecx,[esi+4]         (the planner)
		a.Raw(0x8B, 0x01);                                // mov eax,[ecx]
		a.Raw(0xFF, 0x50, 0x28);                          // call [eax+28h]
		a.Raw(0x8B, 0x88, 0x88, 0x00, 0x00, 0x00);        // mov ecx,[eax+88h]       (FUN_106b9ea0)
		a.Raw(0x53);                                      // push ebx
		a.Call(CaiFactionOf);                             // eax = the member's CAI faction
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J32("next", 0x0F, 0x84);                        // jz next
		a.Raw(0xFF, 0x76, 0x1C);                          // push dword ptr [esi+1Ch] (the lead's, back below)
		a.Raw(0x89, 0x46, 0x1C);                          // mov [esi+1Ch],eax
		a.Raw(0x50);                                      // push eax                (kept: the member's CAI faction)
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0x4E, 0x34);                          // mov ecx,[esi+34h]       (the events manager)
		a.Call(CdirGenerate);
		a.Raw(0x33, 0xC0);                                // xor eax,eax
		a.Raw(0x50);                                      // push eax                (incident)
		a.Raw(0x50);                                      // push eax                (dilemma)
		a.Raw(0x50);                                      // push eax                (mission)
		a.Raw(0x8D, 0x44, 0x24, 0x08);                    // lea eax,[esp+8]
		a.Raw(0x50);                                      // push eax                (&incident)
		a.Raw(0x8D, 0x44, 0x24, 0x08);                    // lea eax,[esp+8]
		a.Raw(0x50);                                      // push eax                (&dilemma)
		a.Raw(0x8D, 0x44, 0x24, 0x08);                    // lea eax,[esp+8]
		a.Raw(0x50);                                      // push eax                (&mission)
		a.Raw(0xFF, 0x74, 0x24, 0x18);                    // push dword ptr [esp+18h] (the member's CAI faction)
		a.Raw(0x8B, 0x4E, 0x30);                          // mov ecx,[esi+30h]       (the selector)
		a.Call(CdirDue);                                  // [esp] mission, [esp+4] dilemma, [esp+8] incident
		a.Raw(0x84, 0xC0);                                // test al,al
		a.J8(0x74, "none");                               // jz none
		a.Raw(0x8B, 0x04, 0x24);                          // mov eax,[esp]           (mission)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "notmission");                         // jz notmission
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0xCE);                                // mov ecx,esi
		a.Call(CdirMission);
		a.Raw(0x6A, 0x01);                                // push 1
		a.J8(0xEB, "logit");                              // jmp logit
		a.Mark("notmission");
		a.Raw(0x8B, 0x44, 0x24, 0x04);                    // mov eax,[esp+4]         (dilemma)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "notdilemma");                         // jz notdilemma
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0xCE);                                // mov ecx,esi
		a.Call(CdirDilemma);
		a.Raw(0x6A, 0x02);                                // push 2
		a.J8(0xEB, "logit");                              // jmp logit
		a.Mark("notdilemma");
		a.Raw(0x8B, 0x44, 0x24, 0x08);                    // mov eax,[esp+8]         (incident)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "none");                               // jz none
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8B, 0xCE);                                // mov ecx,esi
		a.Call(CdirIncident);
		a.Raw(0x6A, 0x03);                                // push 3
		a.J8(0xEB, "logit");                              // jmp logit
		a.Mark("none");
		a.Raw(0x6A, 0x00);                                // push 0
		a.Mark("logit");
		a.Raw(0x53);                                      // push ebx
		CallLog(a, log, LogMemberEvents);
		a.Raw(0x83, 0xC4, 0x10);                          // add esp,10h             (the three events, the CAI faction)
		a.Raw(0x8F, 0x46, 0x1C);                          // pop dword ptr [esi+1Ch] (the lead's CAI faction back)
		a.Mark("next");
		a.Raw(0x45);                                      // inc ebp
		a.J32("member", 0xE9);                            // jmp member
		a.Mark("out");
		a.Raw(0x61);                                      // popad
		a.Raw(0x81, 0xEC, 0x18, 0x01, 0x00, 0x00);        // sub esp,118h            (replaced)
		a.Jmp(CdirTaskResume);
		a.Resolve();
		return at;
	}

	static uint EmitDilemmaHold(Asm a, uint groupSlot, uint log) {
		// FUN_105cbee0(faction; &data) (thiscall ret 4: issue a dilemma), replaces "sub esp,8 / push esi / mov esi,ecx"
		// at its entry (6 bytes). entry: ecx = the faction, [esp+4] = the issue data (1E8h bytes: +0 the dilemma record,
		// +4 / +F0h the two choices' payloads). For a member of the running group (the lead too), where vanilla would
		// drop it (a pending action queued, or a battle in a state other than 0 or 10): counted (FactionStat 3Dh, as
		// vanilla does at the issue), the node built and held (HeldVa) for DilemmaRelease; with HeldSlots held already
		// it is dropped as vanilla does. Anything else runs vanilla.
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad                  (&data at [esp+24h])
		a.Raw(0x8B, 0xF1);                                // mov esi,ecx             (the faction)
		a.Call(groupSlot);                                // eax = its slot, edx = &group
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J32("vanilla", 0x0F, 0x88);                     // js vanilla              (no group, or not a member)
		a.Raw(0x83, 0x3A, 0x02);                          // cmp dword ptr [edx],2
		a.J32("vanilla", 0x0F, 0x82);                     // jb vanilla
		a.Raw(0x8B, 0x86, 0x8C, 0x00, 0x00, 0x00);        // mov eax,[esi+8Ch]
		a.Raw(0x8B, 0x58, 0x08);                          // mov ebx,[eax+8]         (campaign)
		a.Raw(0x8B, 0x83, 0x98, 0x14, 0x00, 0x00);        // mov eax,[ebx+1498h]     (world)
		a.Raw(0x8B, 0x40, 0x2C);                          // mov eax,[eax+2Ch]
		a.Raw(0x3B, 0x42, 0x34);                          // cmp eax,[edx+34h]
		a.J32("vanilla", 0x0F, 0x85);                     // jne vanilla             (the group isn't playing)
		a.Raw(0x8B, 0x83, 0xA8, 0x14, 0x00, 0x00);        // mov eax,[ebx+14A8h]     (pending actions)
		a.Raw(0x83, 0x38, 0x00);                          // cmp dword ptr [eax],0
		a.J8(0x75, "hold");                               // jne hold
		a.Raw(0x8B, 0x83, 0xA4, 0x14, 0x00, 0x00);        // mov eax,[ebx+14A4h]     (pending battle)
		a.Raw(0x8B, 0x40, 0x50);                          // mov eax,[eax+50h]       (its state: FUN_100dbce0 on +4Ch)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J32("vanilla", 0x0F, 0x84);                     // jz vanilla
		a.Raw(0x83, 0xF8, 0x0A);                          // cmp eax,0Ah
		a.J32("vanilla", 0x0F, 0x84);                     // je vanilla              (vanilla pushes it now)
		a.Mark("hold");
		EmitGroupPtr(a, 5, HeldVa);                       // ebp = &held
		a.Raw(0x8B, 0x45, 0x00);                          // mov eax,[ebp]
		a.Raw(0x83, 0xF8, (byte)HeldSlots);               // cmp eax,HeldSlots
		a.J8(0x73, "full");                               // jae full
		a.Raw(0x6A, 0x01);                                // push 1
		a.Raw(0x6A, 0x3D);                                // push 3Dh
		a.Raw(0x8B, 0xCE);                                // mov ecx,esi
		a.Call(FactionStat);
		a.Raw(0x68, 0xF8, 0x01, 0x00, 0x00);              // push 1F8h
		a.Call(OperatorNew);
		a.Raw(0x83, 0xC4, 0x04);                          // add esp,4
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "done");                               // jz done
		a.Raw(0xFF, 0x74, 0x24, 0x24);                    // push dword ptr [esp+24h] (&data)
		a.Raw(0x56);                                      // push esi
		a.Raw(0x8B, 0xC8);                                // mov ecx,eax
		a.Call(DilemmaNode);                              // eax = the node
		a.Raw(0x8B, 0x4D, 0x00);                          // mov ecx,[ebp]
		a.Raw(0x89, 0x44, 0x8D, 0x04);                    // mov [ebp+ecx*4+4],eax
		a.Raw(0x41);                                      // inc ecx
		a.Raw(0x89, 0x4D, 0x00);                          // mov [ebp],ecx
		a.Raw(0x51);                                      // push ecx                (held now)
		a.Raw(0x56);                                      // push esi
		CallLog(a, log, LogDilemmaHeld);
		a.Mark("done");
		a.Raw(0x61);                                      // popad
		a.Raw(0xC2, 0x04, 0x00);                          // ret 4
		a.Mark("full");
		a.Raw(0x50);                                      // push eax
		a.Raw(0x56);                                      // push esi
		CallLog(a, log, LogDilemmaFull);
		a.Mark("vanilla");
		a.Raw(0x61);                                      // popad
		a.Raw(0x83, 0xEC, 0x08);                          // sub esp,8               (replaced)
		a.Raw(0x56);                                      // push esi                (replaced)
		a.Raw(0x8B, 0xF1);                                // mov esi,ecx             (replaced)
		a.Jmp(DilemmaIssueResume);
		a.Resolve();
		return at;
	}

	static uint EmitDilemmaRelease(Asm a, uint log) {
		// GroupTick, phase 1 of the group's turn (ebx = campaign); keeps every register. Once no pending action is queued
		// and no battle runs (state 0 or 10), the first held dilemma goes on as FUN_105cbee0 would have done it: pushed
		// (FUN_105ea330), then the channel [campaign+C1Ch] vt+8 with {faction, the node's copy of the data}, which opens
		// the panel on that clan's PC. A clan no longer played by a human gets none (nobody would choose; the open
		// pending action would stop everyone): its node is freed through its vt+0 (deleting destructor, as
		// FUN_105b60e0 frees a node).
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad
		EmitGroupPtr(a, 6, HeldVa);                       // esi = &held
		a.Raw(0x83, 0x3E, 0x00);                          // cmp dword ptr [esi],0
		a.J8(0x74, "out");                                // je out
		a.Raw(0x8B, 0x83, 0xA8, 0x14, 0x00, 0x00);        // mov eax,[ebx+14A8h]     (pending actions)
		a.Raw(0x83, 0x38, 0x00);                          // cmp dword ptr [eax],0
		a.J8(0x75, "out");                                // jne out                 (a choice or popup still open)
		a.Raw(0x8B, 0x83, 0xA4, 0x14, 0x00, 0x00);        // mov eax,[ebx+14A4h]     (pending battle)
		a.Raw(0x8B, 0x40, 0x50);                          // mov eax,[eax+50h]       (its state)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "free");                               // jz free
		a.Raw(0x83, 0xF8, 0x0A);                          // cmp eax,0Ah
		a.J8(0x75, "out");                                // jne out                 (a battle runs)
		a.Mark("free");
		a.Raw(0x8B, 0x6E, 0x04);                          // mov ebp,[esi+4]         (the first held node)
		a.Raw(0xFF, 0x0E);                                // dec dword ptr [esi]
		a.Raw(0x33, 0xD2);                                // xor edx,edx
		a.Mark("shift");
		a.Raw(0x3B, 0x16);                                // cmp edx,[esi]
		a.J8(0x73, "shifted");                            // jae shifted
		a.Raw(0x8B, 0x44, 0x96, 0x08);                    // mov eax,[esi+edx*4+8]
		a.Raw(0x89, 0x44, 0x96, 0x04);                    // mov [esi+edx*4+4],eax
		a.Raw(0x42);                                      // inc edx
		a.J8(0xEB, "shift");                              // jmp shift
		a.Mark("shifted");
		a.Raw(0x8B, 0x7D, 0x08);                          // mov edi,[ebp+8]         (its faction)
		a.Raw(0x80, 0xBF, 0xA0, 0x06, 0x00, 0x00, 0x00);  // cmp byte ptr [edi+6A0h],0
		a.J8(0x74, "discard");                            // je discard              (handed to the AI)
		a.Raw(0xFF, 0x36);                                // push dword ptr [esi]    (still held)
		a.Raw(0x57);                                      // push edi
		CallLog(a, log, LogDilemmaReleased);
		a.Raw(0x55);                                      // push ebp
		a.Raw(0x8B, 0x8B, 0xA8, 0x14, 0x00, 0x00);        // mov ecx,[ebx+14A8h]
		a.Call(PendingPush);
		a.Raw(0x8D, 0x45, 0x0C);                          // lea eax,[ebp+0Ch]       (the node's copy of the data)
		a.Raw(0x50);                                      // push eax
		a.Raw(0x57);                                      // push edi                ({faction, data} as FUN_105cbee0 builds it)
		a.Raw(0x8B, 0xC4);                                // mov eax,esp
		a.Raw(0x50);                                      // push eax
		a.Raw(0x8D, 0x8B, 0x1C, 0x0C, 0x00, 0x00);        // lea ecx,[ebx+0C1Ch]     (the dilemma channel)
		a.Raw(0x8B, 0x01);                                // mov eax,[ecx]
		a.Raw(0xFF, 0x50, 0x08);                          // call [eax+8]
		a.Raw(0x83, 0xC4, 0x08);                          // add esp,8
		a.J8(0xEB, "out");                                // jmp out
		a.Mark("discard");
		a.Raw(0x6A, 0x01);                                // push 1
		a.Raw(0x57);                                      // push edi
		CallLog(a, log, LogDilemmaDropped);
		a.Raw(0x8B, 0xCD);                                // mov ecx,ebp
		a.Raw(0x8B, 0x01);                                // mov eax,[ecx]
		a.Raw(0x6A, 0x01);                                // push 1
		a.Raw(0xFF, 0x10);                                // call [eax]              (deleting destructor)
		a.Mark("out");
		a.Raw(0x61);                                      // popad
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitDilemmaDiscard(Asm a, uint log) {
		// GroupTurnEnd: frees every dilemma still held (last first) and logs it; keeps every register
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad
		EmitGroupPtr(a, 6, HeldVa);                       // esi = &held
		a.Mark("loop");
		a.Raw(0x8B, 0x06);                                // mov eax,[esi]
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "out");                                // jz out
		a.Raw(0x48);                                      // dec eax
		a.Raw(0x89, 0x06);                                // mov [esi],eax
		a.Raw(0x8B, 0x6C, 0x86, 0x04);                    // mov ebp,[esi+eax*4+4]
		a.Raw(0x6A, 0x02);                                // push 2
		a.Raw(0xFF, 0x75, 0x08);                          // push dword ptr [ebp+8]  (its faction)
		CallLog(a, log, LogDilemmaDropped);
		a.Raw(0x8B, 0xCD);                                // mov ecx,ebp
		a.Raw(0x8B, 0x01);                                // mov eax,[ecx]
		a.Raw(0x6A, 0x01);                                // push 1
		a.Raw(0xFF, 0x10);                                // call [eax]              (deleting destructor)
		a.J8(0xEB, "loop");                               // jmp loop
		a.Mark("out");
		a.Raw(0x61);                                      // popad
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	// ---- route search: a settlement without a map node (build 0.25) -----------------------------------------------
	// The route searches FUN_107aee80 / FUN_107b0450 / FUN_107b1af0 (one template, three copies) make a node at a
	// settlement they find next to the route: at the start, and where a sea step meets a node of type 7 ("sail into
	// an own empty port"). They take that node from FUN_107dfd20(pf; out, &pos, class), which returns a copy of the
	// no-node record DAT_11ad12d4 (+10h = 0, +19h = 0Ch) when no sub-view grid or cell holds a node of that movement
	// class there, and look it up in the node map without checking: the hash FUN_107cef40 reads [[rec+10h]+0Ch], the
	// crash at 107CEF51 after a member's naval landing (NOTES "Naval landing after the move-options popup"). The game's
	// own start / end checks (FUN_10791bb0) test for the no-node record; these steps never did. Now a no-node result
	// skips the step as the search's own "already known" path does: the record allocated right before
	// (FUN_10393ba0(p3, 1Ch, 2)) is freed ([[p3+4]+4004h] -= 20h) and the search goes on where the step ends. Only the
	// case that crashed changes; the same on every PC. Log only on top (at most NodeGuardMaxLogged per process).
	const uint NodeAt = 0x107DFD20;            // thiscall(pf; out, &pos, class) ret 0Ch -> eax = out (1Ch-byte node record)

	static uint EmitNodeGuard(Asm a, int arenaOff, uint skipTo, int search, int check, uint log) {
		// replaces "call FUN_107dfd20" at one of those steps. entry: ecx = pf, [esp+4] out, [esp+8] &pos (x, y: fixed
		// point, 2^20 per map unit), [esp+0Ch] class; past our return address and the arguments (10h bytes) the search's
		// frame, its record arena (argument 3) at [esp+arenaOff]. At skipTo (the join after the step) esi is reloaded or
		// not read, eax / ecx / edx are dead and edi is kept; the three searches never use ebx or ebp.
		uint at = a.Here;
		a.Raw(0xFF, 0x74, 0x24, 0x0C);                    // push dword ptr [esp+0Ch] (class)
		a.Raw(0xFF, 0x74, 0x24, 0x0C);                    // push dword ptr [esp+0Ch] (&pos)
		a.Raw(0xFF, 0x74, 0x24, 0x0C);                    // push dword ptr [esp+0Ch] (out)
		a.Call(NodeAt);                                   // eax = out
		a.Raw(0x83, 0x78, 0x10, 0x00);                    // cmp dword ptr [eax+10h],0 (no node there)
		a.J8(0x74, "none");                               // je none
		a.Raw(0xC2, 0x0C, 0x00);                          // ret 0Ch                 (a node: the step as before)
		a.Mark("none");
		EmitGroupPtr(a, 2, NodeGuardCountVa);             // edx = &logged
		a.Raw(0x83, 0x3A, (byte)NodeGuardMaxLogged);      // cmp dword ptr [edx],NodeGuardMaxLogged
		a.J8(0x73, "free");                               // jae free
		a.Raw(0xFF, 0x02);                                // inc dword ptr [edx]
		a.Raw(0x6A, (byte)check);                         // push check              (a2)
		a.Raw(0x6A, (byte)search);                        // push search             (a1)
		CallLog(a, log, LogNodeSkipped);
		a.Raw(0x8B, 0x54, 0x24, 0x08);                    // mov edx,[esp+8]         (&pos)
		a.Raw(0x8B, 0x42, 0x04);                          // mov eax,[edx+4]         (y)
		a.Raw(0xC1, 0xF8, 0x14);                          // sar eax,14h             (map units)
		a.Raw(0x50);                                      // push eax                (a2)
		a.Raw(0x8B, 0x02);                                // mov eax,[edx]           (x)
		a.Raw(0xC1, 0xF8, 0x14);                          // sar eax,14h
		a.Raw(0x50);                                      // push eax                (a1)
		CallLog(a, log, LogNodeSkippedAt);
		a.Mark("free");
		a.Raw(0x83, 0xC4, 0x10);                          // add esp,10h             (return address, arguments: the search's frame)
		a.Raw(0x8B, 0x84, 0x24); D32(a, arenaOff);        // mov eax,[esp+arenaOff]  (the record arena)
		a.Raw(0x8B, 0x40, 0x04);                          // mov eax,[eax+4]         (its block)
		a.Raw(0x83, 0x80, 0x04, 0x40, 0x00, 0x00, 0xE0);  // add dword ptr [eax+4004h],-20h (the record allocated for the step)
		a.Jmp(skipTo);
		a.Resolve();
		return at;
	}

	static void ApplyNodeGuards(Asm s, uint log) {
		ReserveDataDword(NodeGuardCountVa);
		// { search (1..3), the arena's offset in its frame, check (1 start, 2 along the route), call of FUN_107dfd20,
		// where that step ends }. Frames: FUN_107aee80 sub esp,110h, FUN_107b0450 120h, FUN_107b1af0 104h, each with
		// esi / edi pushed, so argument 3 sits at 124h / 134h / 118h (as their own frees of a known node read it)
		var sites = new uint[][] {
			new uint[] { 1, 0x124, 1, 0x107AF109, 0x107AF16B }, new uint[] { 1, 0x124, 2, 0x107AF941, 0x107AF9C5 },
			new uint[] { 2, 0x134, 1, 0x107B06C5, 0x107B0727 }, new uint[] { 2, 0x134, 2, 0x107B0EED, 0x107B0F71 },
			new uint[] { 3, 0x118, 1, 0x107B1CDF, 0x107B1D41 }, new uint[] { 3, 0x118, 2, 0x107B2506, 0x107B258A } };
		foreach (var x in sites)
			RedirectCall(x[3], NodeAt, Sym("NodeGuard", EmitNodeGuard(s, (int)x[1], x[4], (int)x[0], (int)x[2], log)));
	}

	// ---- crash log (every build since 0.23) -------------------------------------------------------------------------
	// The game writes no crash dump of its own and the 8-player mod's reporter exists only with that mod (and missed the
	// siege-retreat crash, NOTES "Siege: a member retreats"). At the first campaign of the process (CrashLogReset in
	// front of both campaign resets) a vectored exception handler, first in the chain, logs exceptions of error
	// severity (code with both top bits set: access violations, C++ exceptions, ...; not stack overflows: no room to
	// log then) whose address lies in empire.retail.dll's .text (the 8-player mod's slack included) or this mod's
	// section: the code, the address, for an access violation the address accessed, and up to CrashStackSlots return
	// addresses from the stack (CrashStack), at most CrashMaxExceptions per process. It always passes the exception on (EXCEPTION_CONTINUE_
	// SEARCH), reads nothing of the simulation and writes only the log: it can't change or desync the game. Addresses
	// inside the DLL are logged at image base 10000000h, in decimal. AddVectoredExceptionHandler through
	// GetModuleHandleW / GetProcAddress (imported).
	const uint CrashLogVa = HudLastDword + 4;  // +00 installed, +04 the DLL's runtime base, +08 / +0C the original
	                                           // TerminateProcess / ExitProcess (diagnostics build), +10 exceptions logged,
	                                           // +14 VirtualProtect's old protection (diagnostics build)
	const uint CrashLogLastDword = CrashLogVa + 0x14;
	// the route search's missing-node guard (NodeGuard, build 0.25): skipped steps logged so far in this process
	const uint NodeGuardCountVa = CrashLogLastDword + 4;
	const int NodeGuardMaxLogged = 20;
	const int CrashMaxExceptions = 20;
	const int CrashStackSlots = 48;            // return addresses logged per exception (12 up to build 0.24)
	const uint GetModuleHandleWIat = 0x115A1100;
	const uint GetProcAddressIat = 0x115A1190;
	const uint CrashTextRva = 0x015A1000;      // the game's code: [base+1000h, base+CrashTextRva) (.text and the 8-player
	                                           // mod's slack), or this mod's section [crashSectionRva, +20000h)
	static uint crashSectionRva;

	// push the address of the bytes that follow, then go on after them: call over / <bytes> / over:
	static void EmitPushInline(Asm a, byte[] bytes) {
		a.Raw(0xE8); D32(a, bytes.Length);                // call over                (pushes the bytes' address)
		a.Raw(bytes);
	}

	static uint EmitCrashToStatic(Asm a) {
		// eax = an address, ecx = the DLL's runtime base -> eax = the same address at image base 10000000h (unchanged
		// outside the image); changes only eax and the flags
		uint at = a.Here;
		a.Raw(0x52);                                      // push edx
		a.Raw(0x8B, 0xD0);                                // mov edx,eax
		a.Raw(0x2B, 0xD1);                                // sub edx,ecx
		a.Raw(0x81, 0xFA); D32(a, 0x02000000);            // cmp edx,2000000h
		a.J8(0x73, "out");                                // jae out                 (not in the image)
		a.Raw(0x8D, 0x82); D32(a, ImageBase);             // lea eax,[edx+10000000h]
		a.Mark("out");
		a.Raw(0x5A);                                      // pop edx
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitCrashStack(Asm a, uint log) {
		// stdcall(start, base, id) ret 0Ch, keeps every register: logs (two per line, event id) up to CrashStackSlots
		// dwords on this thread's stack from start (at most 2000h bytes, never past its base fs:[4]) that look like
		// return addresses: inside the game's code or this mod's section, right after a call instruction (E8 rel32, or
		// FF /2 of 2, 3, 4, 6 or 7 bytes), at image base 10000000h. Build 0.25: 48 from 8 KB (12 from 1 KB before, and
		// without the call test: the naval-landing crash used them up below the route check)
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad                  (start +24h, base +28h, id +2Ch)
		a.Raw(0x8B, 0x74, 0x24, 0x24);                    // mov esi,[esp+24h]       (start)
		a.Raw(0x8B, 0x6C, 0x24, 0x28);                    // mov ebp,[esp+28h]       (base)
		a.Raw(0xFC);                                      // cld                     (lodsd forwards)
		a.Raw(0x64, 0xA1, 0x04, 0x00, 0x00, 0x00);        // mov eax,fs:[4]          (the stack's base)
		a.Raw(0x8D, 0xBE, 0x00, 0x20, 0x00, 0x00);        // lea edi,[esi+2000h]
		a.Raw(0x3B, 0xF8);                                // cmp edi,eax
		a.J8(0x76, "limit");                              // jbe limit
		a.Raw(0x8B, 0xF8);                                // mov edi,eax
		a.Mark("limit");
		a.Raw(0x33, 0xDB);                                // xor ebx,ebx             (a candidate waiting for its pair)
		a.Raw(0x33, 0xD2);                                // xor edx,edx             (candidates found)
		a.Mark("loop");
		a.Raw(0x3B, 0xF7);                                // cmp esi,edi
		a.J32("flush", 0x0F, 0x83);                       // jae flush
		a.Raw(0xAD);                                      // lodsd
		a.Raw(0x8B, 0xC8);                                // mov ecx,eax
		a.Raw(0x2B, 0xCD);                                // sub ecx,ebp             (offset in the image)
		EmitCrashInCode(a, "hit", "loop");
		a.Mark("hit");
		// eax = the candidate (runtime): only if a call ends right before it (the bytes before an address in the code
		// are mapped: the image's headers or the previous section)
		a.Raw(0x52);                                      // push edx
		a.Raw(0x80, 0x78, 0xFB, 0xE8);                    // cmp byte ptr [eax-5],0E8h (call rel32)
		a.J8(0x74, "iscall");                             // je iscall
		foreach (int k in new int[] { 2, 3, 4, 6, 7 }) {
			a.Raw(0x80, 0x78, (byte)(-k), 0xFF);          // cmp byte ptr [eax-k],0FFh
			a.J8(0x75, "not" + k);                        // jne notk
			a.Raw(0x8A, 0x50, (byte)(1 - k));             // mov dl,[eax-k+1]        (its ModR/M)
			a.Raw(0x80, 0xE2, 0x38);                      // and dl,38h
			a.Raw(0x80, 0xFA, 0x10);                      // cmp dl,10h              (/2: call)
			a.J8(0x74, "iscall");                         // je iscall
			a.Mark("not" + k);
		}
		a.Raw(0x5A);                                      // pop edx
		a.J32("loop", 0xE9);                              // jmp loop                (not a return address)
		a.Mark("iscall");
		a.Raw(0x5A);                                      // pop edx
		a.Raw(0x81, 0xC1); D32(a, ImageBase);             // add ecx,10000000h
		a.Raw(0x85, 0xDB);                                // test ebx,ebx
		a.J8(0x75, "pair");                               // jnz pair
		a.Raw(0x8B, 0xD9);                                // mov ebx,ecx
		a.J8(0xEB, "next");                               // jmp next
		a.Mark("pair");
		a.Raw(0x51);                                      // push ecx                (a2)
		a.Raw(0x53);                                      // push ebx                (a1)
		a.Raw(0xFF, 0x74, 0x24, 0x34);                    // push dword ptr [esp+34h] (id)
		a.Call(log);
		a.Raw(0x33, 0xDB);                                // xor ebx,ebx
		a.Mark("next");
		a.Raw(0x42);                                      // inc edx
		a.Raw(0x83, 0xFA, (byte)CrashStackSlots);         // cmp edx,CrashStackSlots
		a.J32("loop", 0x0F, 0x82);                        // jb loop
		a.Mark("flush");
		a.Raw(0x85, 0xDB);                                // test ebx,ebx
		a.J8(0x74, "done");                               // jz done
		a.Raw(0x6A, 0x00);                                // push 0                  (a2)
		a.Raw(0x53);                                      // push ebx                (a1)
		a.Raw(0xFF, 0x74, 0x24, 0x34);                    // push dword ptr [esp+34h] (id)
		a.Call(log);
		a.Mark("done");
		a.Raw(0x61);                                      // popad
		a.Raw(0xC2, 0x0C, 0x00);                          // ret 0Ch
		a.Resolve();
		return at;
	}

	static void EmitCrashInCode(Asm a, string inCode, string outside) {
		// ecx = an offset from the DLL's base: on to inCode if it lies in the game's code or this mod's section, else
		// to outside (both labels of the calling routine, within short reach); changes only the flags
		a.Raw(0x81, 0xF9); D32(a, 0x1000);                // cmp ecx,1000h
		a.J8(0x72, outside);                              // jb outside
		a.Raw(0x81, 0xF9); D32(a, CrashTextRva);          // cmp ecx,CrashTextRva
		a.J8(0x72, inCode);                               // jb inCode               (.text)
		a.Raw(0x81, 0xF9); D32(a, crashSectionRva);       // cmp ecx,this section
		a.J8(0x72, outside);                              // jb outside
		a.Raw(0x81, 0xF9); D32(a, crashSectionRva + 0x20000);   // cmp ecx,its end
		a.J8(0x73, outside);                              // jae outside
	}

	static uint EmitCrashVeh(Asm a, uint log, uint toStatic, uint stack) {
		// vectored exception handler stdcall(EXCEPTION_POINTERS*) ret 4: logs an exception of error severity raised in
		// the game's code (see above), up to CrashMaxExceptions per process; returns EXCEPTION_CONTINUE_SEARCH (0) always
		uint at = a.Here;
		a.Raw(0x60);                                      // pushad                  (pointers at +24h)
		a.Raw(0x8B, 0x74, 0x24, 0x24);                    // mov esi,[esp+24h]       (EXCEPTION_POINTERS)
		a.Raw(0x8B, 0x1E);                                // mov ebx,[esi]           (ExceptionRecord)
		a.Raw(0x8B, 0x13);                                // mov edx,[ebx]           (code)
		a.Raw(0x8B, 0xC2);                                // mov eax,edx
		a.Raw(0x25); D32(a, 0xC0000000);                  // and eax,0C0000000h
		a.Raw(0x3D); D32(a, 0xC0000000);                  // cmp eax,0C0000000h
		a.J32("out", 0x0F, 0x85);                         // jne out
		a.Raw(0x81, 0xFA); D32(a, 0xC00000FD);            // cmp edx,0C00000FDh      (stack overflow)
		a.J32("out", 0x0F, 0x84);                         // je out
		EmitGroupPtr(a, 7, CrashLogVa);                   // edi = &crashLog
		a.Raw(0x83, 0x7F, 0x10, (byte)CrashMaxExceptions);   // cmp dword ptr [edi+10h],CrashMaxExceptions
		a.J32("out", 0x0F, 0x83);                         // jae out
		a.Raw(0x8B, 0x4B, 0x0C);                          // mov ecx,[ebx+0Ch]       (ExceptionAddress)
		a.Raw(0x2B, 0x4F, 0x04);                          // sub ecx,[edi+4]         (offset from the base)
		EmitCrashInCode(a, "ours", "out_near");
		a.Mark("ours");
		a.Raw(0xFF, 0x47, 0x10);                          // inc dword ptr [edi+10h]
		a.Raw(0x8B, 0x4F, 0x04);                          // mov ecx,[edi+4]         (base)
		a.Raw(0x8B, 0x43, 0x0C);                          // mov eax,[ebx+0Ch]
		a.Call(toStatic);
		a.Raw(0x50);                                      // push eax                (a2)
		a.Raw(0x52);                                      // push edx                (a1: code)
		CallLog(a, log, LogException);
		a.Raw(0x81, 0xFA); D32(a, 0xC0000005);            // cmp edx,0C0000005h      (access violation)
		a.J8(0x75, "stack");                              // jne stack
		a.Raw(0x83, 0x7B, 0x10, 0x02);                    // cmp dword ptr [ebx+10h],2 (NumberParameters)
		a.J8(0x72, "stack");                              // jb stack
		a.Raw(0xFF, 0x73, 0x18);                          // push dword ptr [ebx+18h] (the address)
		a.Raw(0xFF, 0x73, 0x14);                          // push dword ptr [ebx+14h] (read / write / execute)
		CallLog(a, log, LogExceptionAccess);
		a.Mark("stack");
		a.Raw(0x8B, 0x46, 0x04);                          // mov eax,[esi+4]         (ContextRecord)
		a.Raw(0x8B, 0x80, 0xC4, 0x00, 0x00, 0x00);        // mov eax,[eax+0C4h]      (its Esp)
		a.Raw(0x6A, (byte)LogExceptionStack);             // push id
		a.Raw(0x51);                                      // push ecx                (base)
		a.Raw(0x50);                                      // push eax                (start)
		a.Call(stack);
		a.Mark("out_near");
		a.Mark("out");
		a.Raw(0x61);                                      // popad
		a.Raw(0x33, 0xC0);                                // xor eax,eax             (EXCEPTION_CONTINUE_SEARCH)
		a.Raw(0xC2, 0x04, 0x00);                          // ret 4
		a.Resolve();
		return at;
	}

	static uint crashInstallPopAt;

	static uint EmitCrashLogRuntime(Asm a, uint log) {
		// the exception handler (and in the diagnostics build the exit stubs), then CrashLogInstall (returned): once per
		// process, keeps every register and the flags
		uint toStatic = Sym("CrashToStatic", EmitCrashToStatic(a));
		uint stack = Sym("CrashStack", EmitCrashStack(a, log));
		uint veh = Sym("CrashVeh", EmitCrashVeh(a, log, toStatic, stack));
		uint termStub = 0, exitStub = 0;
		if (Diagnostics) {
			termStub = Sym("DiagTerminateStub", EmitDiagExitStub(a, log, toStatic, stack, 1));
			exitStub = Sym("DiagExitStub", EmitDiagExitStub(a, log, toStatic, stack, 2));
		}
		uint at = Sym("CrashLogInstall", a.Here);
		a.Raw(0x9C);                                      // pushfd
		a.Raw(0x60);                                      // pushad
		a.Raw(0xE8, 0x00, 0x00, 0x00, 0x00);              // call $+5
		crashInstallPopAt = a.Here;
		a.Raw(0x5B);                                      // pop ebx
		a.Raw(0x8D, 0xBB); D32(a, CrashLogVa - crashInstallPopAt);   // lea edi,[ebx+crashLog-popAt]
		a.Raw(0x83, 0x3F, 0x00);                          // cmp dword ptr [edi],0
		a.J32("out", 0x0F, 0x85);                         // jne out                 (done before)
		a.Raw(0xC7, 0x07, 0x01, 0x00, 0x00, 0x00);        // mov dword ptr [edi],1
		a.Raw(0x8B, 0xC3);                                // mov eax,ebx
		a.Raw(0x2D); D32(a, crashInstallPopAt - ImageBase);   // sub eax,popAt-10000000h
		a.Raw(0x89, 0x47, 0x04);                          // mov [edi+4],eax         (base)
		EmitPushInline(a, Encoding.Unicode.GetBytes("kernel32.dll\0"));
		a.Raw(0xFF, 0x93); D32(a, GetModuleHandleWIat - crashInstallPopAt);   // call [ebx+GetModuleHandleW]
		a.Raw(0x8B, 0xF0);                                // mov esi,eax             (kernel32)
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "logged");                             // jz logged               (eax = 0: not installed)
		EmitPushInline(a, Encoding.ASCII.GetBytes("AddVectoredExceptionHandler\0"));
		a.Raw(0x56);                                      // push esi
		a.Raw(0xFF, 0x93); D32(a, GetProcAddressIat - crashInstallPopAt);     // call [ebx+GetProcAddress]
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, "logged");                             // jz logged
		a.Raw(0x8D, 0x93); D32(a, veh - crashInstallPopAt);   // lea edx,[ebx+veh-popAt]
		a.Raw(0x52);                                      // push edx
		a.Raw(0x6A, 0x01);                                // push 1                  (first in the chain)
		a.Raw(0xFF, 0xD0);                                // call eax
		a.Mark("logged");
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.Raw(0x0F, 0x95, 0xC0);                          // setne al
		a.Raw(0x0F, 0xB6, 0xC0);                          // movzx eax,al
		a.Raw(0x6A, 0x00);                                // push 0                  (a2)
		a.Raw(0x50);                                      // push eax                (a1: installed)
		CallLog(a, log, LogCrashLogInstalled);
		if (Diagnostics) {
			// the exit catcher: TerminateProcess / ExitProcess in the import table point to the stubs
			a.Raw(0x85, 0xF6);                            // test esi,esi            (kernel32)
			a.J32("out", 0x0F, 0x84);                     // jz out
			a.Raw(0x6A, 0x00);                            // push 0                  (a2)
			a.Raw(0x6A, 0x00);                            // push 0                  (a1: catcher installed, filled below)
			EmitPushInline(a, Encoding.ASCII.GetBytes("VirtualProtect\0"));
			a.Raw(0x56);                                  // push esi
			a.Raw(0xFF, 0x93); D32(a, GetProcAddressIat - crashInstallPopAt);   // call [ebx+GetProcAddress]
			a.Raw(0x85, 0xC0);                            // test eax,eax
			a.J32("catcher", 0x0F, 0x84);                 // jz catcher
			a.Raw(0x8B, 0xE8);                            // mov ebp,eax             (VirtualProtect)
			EmitDiagSwapSlot(a, TerminateProcessIat, termStub, 0x08, "swap1");
			a.Raw(0x0F, 0xB6, 0xC0);                      // movzx eax,al
			a.Raw(0x89, 0x04, 0x24);                      // mov [esp],eax           (catcher installed)
			EmitDiagSwapSlot(a, ExitProcessIat, exitStub, 0x0C, "swap2");
			a.Raw(0x20, 0x04, 0x24);                      // and [esp],al
			a.Mark("catcher");
			CallLog(a, log, LogDiagInstalled);
		}
		a.Mark("out");
		a.Raw(0x61);                                      // popad
		a.Raw(0x9D);                                      // popfd
		a.Raw(0xC3);                                      // ret
		a.Resolve();
		return at;
	}

	static uint EmitCrashLogReset(Asm a, uint install, uint reset) {
		// jumped to by a campaign constructor in place of the campaign reset: install, then the reset as before
		uint at = a.Here;
		a.Call(install);
		a.Jmp(reset);
		return at;
	}

	// ---- diagnostics build (install.ps1 -Diagnostics; off in every normal build) --------------------------------
	// For a bug hunt with the user: the exit catcher, and the hunt's own log points. The exit catcher (at
	// CrashLogInstall): TerminateProcess / ExitProcess in the import table point to stubs that log the exit, its caller
	// and the candidate return addresses on the stack, then go on to Windows (it rewrites the import table at run time:
	// for a bug hunt only). A hunt's log points: RedirectCall a call site to EmitDiagCallResult (logs the result and
	// passes it on) in Build when Diagnostics is set, with its event text appended to DiagLogEvents. The siege-retreat
	// hunt's points (NOTES "Siege: a member retreats", diagnostics runs 1 and 2) were taken out once 0.23 was confirmed.
	static readonly string[] DiagLogEvents = {
		"!EXIT the game ends itself: %d (1 TerminateProcess, 2 ExitProcess), exit code %d",         // base+0
		"!EXIT called from %d, DLL loaded at %d",                                                   // base+1
		"!EXIT stack %d %d",                                                                        // base+2
		"!DIAG exit catcher installed %b",                                                          // base+3
	};
	// their ids follow LogEvents (base = LogEvents.Length)
	static readonly int LogDiagExit = LogEvents.Length + 0, LogDiagExitFrom = LogEvents.Length + 1,
		LogDiagExitStack = LogEvents.Length + 2, LogDiagInstalled = LogEvents.Length + 3;
	const uint TerminateProcessIat = 0x115A124C;
	const uint ExitProcessIat = 0x115A1310;

	static uint EmitDiagExitStub(Asm a, uint log, uint toStatic, uint stack, int kind) {
		// stands in for TerminateProcess (kind 1: stdcall(process, code)) or ExitProcess (kind 2: stdcall(code)) in the
		// import table: logs the exit, its caller and the stack, then goes on to the original with the stack as on entry
		uint at = a.Here;
		a.Raw(0x9C);                                      // pushfd
		a.Raw(0x60);                                      // pushad                  (return address at +24h, arguments from +28h)
		EmitGroupPtr(a, 7, CrashLogVa);                   // edi = &crashLog
		a.Raw(0x8B, 0x4F, 0x04);                          // mov ecx,[edi+4]         (base)
		a.Raw(0xFF, 0x74, 0x24, (byte)(kind == 1 ? 0x2C : 0x28));   // push dword ptr [esp+2Ch / 28h] (exit code)
		a.Raw(0x6A, (byte)kind);                          // push kind
		CallLog(a, log, LogDiagExit);
		a.Raw(0x51);                                      // push ecx                (base)
		a.Raw(0x8B, 0x44, 0x24, 0x28);                    // mov eax,[esp+28h]       (the caller, after the push)
		a.Call(toStatic);
		a.Raw(0x50);                                      // push eax
		CallLog(a, log, LogDiagExitFrom);
		a.Raw(0x8D, 0x44, 0x24, 0x28);                    // lea eax,[esp+28h]       (the caller's stack)
		a.Raw(0x6A, (byte)LogDiagExitStack);              // push id
		a.Raw(0x51);                                      // push ecx                (base)
		a.Raw(0x50);                                      // push eax                (start)
		a.Call(stack);
		a.Raw(0x61);                                      // popad
		a.Raw(0x9D);                                      // popfd
		a.Raw(0x50);                                      // push eax
		a.Raw(0xE8, 0x00, 0x00, 0x00, 0x00);              // call $+5
		uint popAt = a.Here;
		a.Raw(0x58);                                      // pop eax
		a.Raw(0x8B, 0x80); D32(a, CrashLogVa + (uint)(kind == 1 ? 8 : 0x0C) - popAt);   // mov eax,[eax+original-popAt]
		a.Raw(0x87, 0x04, 0x24);                          // xchg eax,[esp]          (eax back, the original on the stack)
		a.Raw(0xC3);                                      // ret                     (to the original)
		return at;
	}

	static void EmitDiagSwapSlot(Asm a, uint iat, uint stub, int saveOff, string done) {
		// inside CrashLogInstall (ebx = popAt there, edi = &crashLog, ebp = VirtualProtect): the import slot iat -> stub,
		// its original kept at [edi+saveOff]; esi kept; al = 1 if done. done: a label of its own (the install resolves)
		a.Raw(0x8D, 0x8B); D32(a, iat - crashInstallPopAt);   // lea ecx,[ebx+iat-popAt]
		a.Raw(0x8B, 0x01);                                // mov eax,[ecx]
		a.Raw(0x89, 0x47, (byte)saveOff);                 // mov [edi+saveOff],eax
		a.Raw(0x51);                                      // push ecx                (kept)
		a.Raw(0x8D, 0x47, 0x14);                          // lea eax,[edi+14h]       (old protection)
		a.Raw(0x50);                                      // push eax
		a.Raw(0x6A, 0x04);                                // push 4                  (PAGE_READWRITE)
		a.Raw(0x6A, 0x04);                                // push 4                  (size)
		a.Raw(0x51);                                      // push ecx
		a.Raw(0xFF, 0xD5);                                // call ebp                (VirtualProtect)
		a.Raw(0x59);                                      // pop ecx
		a.Raw(0x85, 0xC0);                                // test eax,eax
		a.J8(0x74, done);                                 // jz done                 (al = 0)
		a.Raw(0x8D, 0x93); D32(a, stub - crashInstallPopAt);   // lea edx,[ebx+stub-popAt]
		a.Raw(0x89, 0x11);                                // mov [ecx],edx
		a.Raw(0x8D, 0x47, 0x14);                          // lea eax,[edi+14h]
		a.Raw(0x50);                                      // push eax
		a.Raw(0xFF, 0x77, 0x14);                          // push dword ptr [edi+14h] (back to the old protection)
		a.Raw(0x6A, 0x04);                                // push 4
		a.Raw(0x51);                                      // push ecx
		a.Raw(0xFF, 0xD5);                                // call ebp
		a.Raw(0xB0, 0x01);                                // mov al,1
		a.Mark(done);
	}

	static uint EmitDiagCallResult(Asm a, uint log, uint target, int args, bool cdecl, int id) {
		// a bug hunt's log point: replaces "call target" with args stack arguments (thiscall / stdcall: the callee pops
		// them; cdecl: the caller): the same call with ecx and copies of the arguments, then logs eax (a1), returns its result
		uint at = a.Here;
		for (int i = 0; i < args; i++) a.Raw(0xFF, 0x74, 0x24, (byte)(4 * args));   // push dword ptr [esp+4*args]
		a.Call(target);
		if (cdecl && args > 0) a.Raw(0x83, 0xC4, (byte)(4 * args));   // add esp,4*args
		a.Raw(0x6A, 0x00);                                // push 0                  (a2)
		a.Raw(0x50);                                      // push eax                (a1: the result)
		CallLog(a, log, id);
		if (cdecl || args == 0) a.Raw(0xC3);              // ret
		else a.Raw(0xC2, (byte)(4 * args), 0x00);         // ret 4*args
		return at;
	}

	// ---- desync fixes (standalone builds only) -------------------------------------------------------------------
	// Found by Tasman Modding (8-player co-op mod). On top of the 8-player mod its own versions sit at these sites
	// already, so Build applies these only to the original DLL; players get the same desync handling either way.

	// Floating-point modes. Every PC must run the simulation's maths identically. The engine never sets the CPU's
	// floating-point modes itself (the only FLDCW/LDMXCSR in it are float->int helpers that restore the previous mode,
	// and CRT internals), and TBB copies the main thread's modes to its workers. So anything that changes them on one
	// PC (overlays, anti-virus hooks, drivers, code run on alt-tab) makes that PC's simulation drift. Fix: load the
	// MSVC defaults (x87 control 027Fh: 53-bit precision, round to nearest, exceptions masked; MXCSR 1F80h) at every
	// session update, campaign tick and battle tick. Where nothing changed them this does nothing.
	// The session update: FUN_10ef9a20 (fastcall session, the sync-check kick loop below) is called by both session
	// updates, FUN_10f03e80 (10F03F84) and the running game's FUN_10f2cb00 (10F2CB45), every update in every mode
	// (lobby, campaign map, battle, loading screens). Up to build 0.25 this pin sat at the call 100B190C (FUN_100b1810,
	// vtable 115AAA9C slot 3), which runs in one other mode only (build 0.15: not on the campaign map); the 8-player
	// mod v1.14 found the same and moved its per-frame code to this entry.
	const uint SessionCheckAt = 0x10EF9A20;    // FUN_10ef9a20 entry: sub esp,34h / push ebx / mov ebx,ecx (6 bytes)
	const uint SessionCheckResume = 0x10EF9A26;
	const uint BattleTickAt = 0x10227D40;      // battle tick (vtable slot 33): push [esp+8] / mov ecx,[esp+10h]
	const uint BattleTickResume = 0x10227D48;

	static void EmitPinFloatModes(Asm a) {
		a.Raw(0x83, 0xEC, 0x04);                          // sub esp,4
		a.Raw(0x66, 0xC7, 0x04, 0x24, 0x7F, 0x02);        // mov word ptr [esp],027Fh
		a.Raw(0xD9, 0x2C, 0x24);                          // fldcw word ptr [esp]
		a.Raw(0xC7, 0x04, 0x24, 0x80, 0x1F, 0x00, 0x00);  // mov dword ptr [esp],1F80h
		a.Raw(0x0F, 0xAE, 0x14, 0x24);                    // ldmxcsr dword ptr [esp]
		a.Raw(0x83, 0xC4, 0x04);                          // add esp,4
	}

	static uint EmitSessionPin(Asm a) {
		// jumped to from FUN_10ef9a20's entry (ecx = session, [esp] = its return address; the flags are dead at a
		// function entry): the modes, then the replaced prologue
		uint at = a.Here;
		EmitPinFloatModes(a);
		a.Raw(0x83, 0xEC, 0x34);                          // sub esp,34h             (replaced)
		a.Raw(0x53);                                      // push ebx                (replaced)
		a.Raw(0x8B, 0xD9);                                // mov ebx,ecx             (replaced)
		a.Jmp(SessionCheckResume);
		return at;
	}

	const uint CampaignTick = 0x10703EA0;      // FUN_10703ea0 entry: mov eax,5090h / call __alloca_probe (10 bytes)
	const uint AllocaProbe = 0x114FC1B0;

	static uint EmitTickPin(Asm a) {
		// jumped to from the campaign tick's entry (ecx = campaign, every PC, every tick, any phase): the modes (the
		// campaign simulation starts here), then the replaced prologue
		uint at = a.Here;
		EmitPinFloatModes(a);
		a.Raw(0xB8, 0x90, 0x50, 0x00, 0x00);              // mov eax,5090h           (replaced)
		a.Call(AllocaProbe);                              // call __alloca_probe     (replaced)
		a.Jmp(CampaignTick + 10);
		return at;
	}

	static uint EmitBattleTickPin(Asm a) {
		uint at = a.Here;
		EmitPinFloatModes(a);
		a.Raw(0xFF, 0x74, 0x24, 0x08);                    // push dword ptr [esp+8]  (replaced instructions)
		a.Raw(0x8B, 0x4C, 0x24, 0x10);                    // mov ecx,[esp+10h]
		a.Jmp(BattleTickResume);
		return at;
	}

	// Battle desyncs no longer drop the player. A battle can't be resynced, so when its checksums differ the engine
	// disconnects (mp_desync_kick_enabled): the desync handler FUN_10ee9a50 drops the local player, and FUN_10ef9a20
	// (another player reported a desync) has the host kick the reported players / the reported client leave. Both
	// skip the kick while a battle runs ([session+596D0h] = battle environment, the handler's own test for
	// "mp_battle_desync"). The battle carries on; back on the map the campaign checksums catch any difference and the
	// automatic resync copies the host's state to everyone. Campaign desyncs keep the original behaviour; the absolute
	// flag reads (relocated) stay untouched.
	const uint DesyncKickAt = 0x10EE9A71;        // mov ecx,[edi+2BE74h] (6 bytes); edi = session+4
	const uint DesyncKickResume = 0x10EE9A77;
	const uint DesyncKickSkip = 0x10EE9A8D;
	const uint ReportKickAt = 0x10EF9A87;        // push ebp / push edi / lea eax,[esp+10h] (6 bytes); ebx = session
	const uint ReportKickResume = 0x10EF9A8D;
	const uint ReportKickSkip = 0x10EF9B29;

	// The DESYNC lines 25 / 26: at most one per DesyncLogMs each, with the detections since the last one (this one
	// included). The 8-player mod v1.14 found its desync lines repeated with every sync check (about 3 a second, one
	// tester log held 38,000 copies); whether FUN_10ee9a50 itself runs again with each check while a battle stays out of
	// sync is unproven. The first detection is always logged. GetTickCount only times the log, never the game.
	const uint DesyncLogVa = NodeGuardCountVa + 4;   // +00 line 25: GetTickCount of its last line (0 = none yet; odd
	                                                 // otherwise), +04 detections since; +08 / +0C line 26 the same
	const uint DesyncLogLastDword = DesyncLogVa + 0x0C;
	const int DesyncLogMs = 10000;
	const uint GetTickCountIat = 0x115A1274;

	static void EmitDesyncLog(Asm a, uint log, int id, uint lastVa) {
		// keeps every register; changes the flags
		string tag = "desynclog" + id;
		a.Raw(0x60);                                      // pushad
		EmitGroupPtr(a, 3, lastVa);                       // ebx = &last
		a.Raw(0xFF, 0x43, 0x04);                          // inc dword ptr [ebx+4]   (detections)
		a.Raw(0xFF, 0x93); D32(a, unchecked((int)(GetTickCountIat - lastVa)));   // call [ebx+GetTickCount] (eax = now)
		a.Raw(0x83, 0x3B, 0x00);                          // cmp dword ptr [ebx],0   (no line yet)
		a.J8(0x74, tag + "_log");                         // je log
		a.Raw(0x8B, 0xC8);                                // mov ecx,eax
		a.Raw(0x2B, 0x0B);                                // sub ecx,[ebx]           (ms since the last line)
		a.Raw(0x81, 0xF9); D32(a, DesyncLogMs);           // cmp ecx,DesyncLogMs
		a.J8(0x72, tag + "_skip");                        // jb skip
		a.Mark(tag + "_log");
		a.Raw(0x83, 0xC8, 0x01);                          // or eax,1                (never 0)
		a.Raw(0x89, 0x03);                                // mov [ebx],eax
		a.Raw(0x6A, 0x00);                                // push 0                  (a2)
		a.Raw(0xFF, 0x73, 0x04);                          // push dword ptr [ebx+4]  (a1: detections)
		a.Raw(0xC7, 0x43, 0x04, 0x00, 0x00, 0x00, 0x00);  // mov dword ptr [ebx+4],0
		CallLog(a, log, id);
		a.Mark(tag + "_skip");
		a.Raw(0x61);                                      // popad
	}

	static uint EmitBattleNoKick(Asm a, uint log) {
		// edi = session+4 (FUN_10ee9a50's this); the flags are dead here and at both resume points
		uint at = a.Here;
		a.Raw(0x83, 0xBF, 0xCC, 0x96, 0x05, 0x00, 0x00);  // cmp dword ptr [edi+596CCh],0   (battle running?)
		a.J32("skip", 0x0F, 0x85);                        // jne -> no kick
		EmitDesyncLog(a, log, LogDesyncOther, DesyncLogVa + 8);
		a.Raw(0x8B, 0x8F, 0x74, 0xBE, 0x02, 0x00);        // mov ecx,[edi+2BE74h]          (replaced instruction)
		a.Jmp(DesyncKickResume);
		a.Mark("skip");
		EmitDesyncLog(a, log, LogDesyncBattle, DesyncLogVa);
		a.Jmp(DesyncKickSkip);
		a.Resolve();
		return at;
	}

	static uint EmitReportNoKick(Asm a) {
		uint at = a.Here;
		a.Raw(0x83, 0xBB, 0xD0, 0x96, 0x05, 0x00, 0x00);  // cmp dword ptr [ebx+596D0h],0
		a.J32("skip", 0x0F, 0x85);                        // jne -> no kick
		a.Raw(0x55, 0x57);                                // push ebp / push edi            (replaced instructions)
		a.Raw(0x8D, 0x44, 0x24, 0x10);                    // lea eax,[esp+10h]
		a.Jmp(ReportKickResume);
		a.Mark("skip");
		a.Jmp(ReportKickSkip);
		a.Resolve();
		return at;
	}

	// Log lines for the drops FUN_10ef9a20 really makes. It runs whenever [conn+18DCh] changes (about every 300 ms, in
	// the lobby too) and walks a list of 8-byte entries (first dword = player id (?)), normally empty: the host drops
	// each entry (FUN_10f02c10(entry, 2)), a client leaves when an entry is itself (FUN_10f033e0(3)). Only reached
	// outside battles (ReportNoKick skips the walk in a battle). Both sites have no relocation and no jump into them;
	// esi = &entry, edi = [session+2BE50h].
	const uint ReportHostKickAt = 0x10EF9AC1;    // push 2 / push esi / mov ecx,edi (5 bytes), then call FUN_10f02c10
	const uint ReportLeaveAt = 0x10EF9AD1;       // jne 10EF9ADC / push 3 / mov ecx,edi (6 bytes), then call FUN_10f033e0

	static uint EmitReportHostKickLog(Asm a, uint log) {
		uint at = a.Here;
		a.Raw(0x6A, 0x00);                                // push 0
		a.Raw(0xFF, 0x36);                                // push dword ptr [esi]   (player id (?))
		CallLog(a, log, LogReportHostKick);
		a.Raw(0x6A, 0x02);                                // push 2                 (replaced instructions)
		a.Raw(0x56);                                      // push esi
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi
		a.Jmp(0x10EF9AC6);                                // call FUN_10f02c10
		return at;
	}

	static uint EmitReportLeaveLog(Asm a, uint log) {
		uint at = a.Here;
		a.J8(0x74, "leave");                              // je leave               (the entry is this PC; flags of cmp eax,[edi])
		a.Jmp(0x10EF9ADC);                                // next entry
		a.Mark("leave");
		a.Raw(0x6A, 0x00, 0x6A, 0x00);                    // push 0 / push 0
		CallLog(a, log, LogReportLeave);
		a.Raw(0x6A, 0x03);                                // push 3                 (replaced instructions)
		a.Raw(0x8B, 0xCF);                                // mov ecx,edi
		a.Jmp(0x10EF9AD7);                                // call FUN_10f033e0
		a.Resolve();
		return at;
	}

	// Save/load screens leak the player's Windows locale into the simulation. FUN_110b83f0 (run when the save list,
	// load list or save dialog opens, to format save dates) calls _wsetlocale(LC_ALL, "<language>_<country>.<cp>").
	// Only some of those screens call FUN_110b55d0 to go back to "C", and only if they still own the token; so after a
	// player opens Save or Load, the C runtime on that PC stays in the Windows locale for the rest of the session:
	// number parsing/printing (decimal comma on German, Czech, French, Russian... Windows), case rules (Turkish I).
	// Fix: switch only LC_TIME there (all those screens need is the dates); everything else stays "C".
	const uint SaveScreenLocaleCategory = 0x110B84E1;   // push 0 (LC_ALL) -> push 5 (LC_TIME), before call _wsetlocale

	// Automatic campaign resync. On a campaign desync FUN_10f058d0 marks a resync as pending ([resync+30h] = 1) and
	// tells its listeners, which open the "mp_campaign_desync" popup. Nothing happens until someone presses OK there
	// (FUN_11103d10 -> FUN_10f2d4b0(session, 1), which sends message 0xAC); Cancel or leaving it drops the player.
	// Fix: accept straight away, exactly as the OK button does. The popup still shows the resync progress.
	const uint ResyncNotifyCall = 0x10F05914;  // call FUN_102fc670 (notify listeners); esi = resync, edi = session
	const uint NotifyListeners = 0x102FC670;   // thiscall(list; arg) ret 4
	const uint AnswerResync = 0x10F2D4B0;      // thiscall(resync; session, bool accept) ret 8

	static uint EmitAutoResync(Asm a, uint log) {
		uint at = a.Here;
		a.Raw(0x6A, 0x00, 0x6A, 0x00);                    // push 0 / push 0
		CallLog(a, log, LogResyncAuto);
		a.Raw(0xFF, 0x74, 0x24, 0x04);                    // push dword ptr [esp+4]  (the listeners' argument)
		a.Call(NotifyListeners);                          // ecx = esi on entry, as the original call
		a.Raw(0x6A, 0x01);                                // push 1                  (accept)
		a.Raw(0x57);                                      // push edi                (session)
		a.Raw(0x8B, 0xCE);                                // mov ecx,esi             (resync state)
		a.Call(AnswerResync);
		a.Raw(0xC2, 0x04, 0x00);                          // ret 4
		return at;
	}

	// Host resync key (Ctrl+Shift+F9): removed in build 0.17. Polled at the campaign tick it started the host's resync
	// alone, which made a real desync on every PC and a crash or the kick (NOTES "Next steps", build 0.16). Kept: the
	// "force" answer below (no PC sends value 2 now). The original design:
	// A resync only starts on a PC that noticed a checksum mismatch itself. Desyncs
	// that hang the game instead (one PC stuck on an AI turn while another thinks it is a player's turn) never start
	// one, and players who didn't notice ignore the others' 0xAC "accept" messages (FUN_10efa140 needs state 1..3).
	// Once every PC has accepted, the host saves the campaign, sends the file and everyone loads it. Fix:
	//   - the host presses Ctrl+Shift+F9 (campaign, no resync running): it starts its own resync and broadcasts 0xAC
	//     with value 2 ("force");
	//   - every PC, the host included, that receives a "force" while idle starts a resync exactly as on a detected
	//     desync (FUN_10f058d0: popup + the auto-accept above), then the message counts as a normal accept.
	// FUN_10f058d0 tests only game state 3 (FUN_10ef1b40([session+596F0h]), which a hosted lobby has too), the busy
	// flag (vfunc 84h of session+8) and an idle resync: no campaign or battle test (the 8-player mod v1.14 found this).
	// A force arriving in the lobby or a battle could start one there; nothing sends it since build 0.17.
	const uint ResyncAnswerCall = 0x10F10E2D;  // message 0xAC: call FUN_10efa140(resync; session, is_local, accept)
	const uint ResyncAnswer = 0x10EFA140;
	const uint StartResync = 0x10F058D0;       // thiscall(resync; session) ret 4

	static uint EmitForcedResyncAnswer(Asm a, uint log) {
		uint at = a.Here;
		a.Raw(0x80, 0x7C, 0x24, 0x0C, 0x02);              // cmp byte ptr [esp+0Ch],2   (accept == force?)
		a.J8(0x75, "go");                                 // jne go
		a.Raw(0xC6, 0x44, 0x24, 0x0C, 0x01);              // mov byte ptr [esp+0Ch],1   (counts as a normal accept)
		a.Raw(0x83, 0x79, 0x30, 0x00);                    // cmp dword ptr [ecx+30h],0  (no resync running)
		a.J8(0x75, "go");                                 // jne go
		a.Raw(0x6A, 0x00, 0x6A, 0x00);                    // push 0 / push 0
		CallLog(a, log, LogResyncForced);
		a.Raw(0x51);                                      // push ecx
		a.Raw(0xFF, 0x74, 0x24, 0x08);                    // push dword ptr [esp+8]     (session)
		a.Call(StartResync);                              // ecx = resync
		a.Raw(0x59);                                      // pop ecx
		a.Mark("go");
		a.Jmp(ResyncAnswer);
		a.Resolve();
		return at;
	}

	static void ApplyDesyncFixes(Asm s, uint log) {
		ExpectBytes(SaveScreenLocaleCategory, 0x6A, 0x00, 0xE8);
		PutBytes(SaveScreenLocaleCategory + 1, new byte[] { 0x05 });
		ReserveDataDword(DesyncLogLastDword);
		ExpectBytes(SessionCheckAt, 0x83, 0xEC, 0x34, 0x53, 0x8B, 0xD9);
		PutJmp(SessionCheckAt, Sym("SessionPin", EmitSessionPin(s)), 6);
		ExpectBytes(CampaignTick, 0xB8, 0x90, 0x50, 0x00, 0x00, 0xE8, 0x06, 0x83, 0xDF, 0x00);
		PutJmp(CampaignTick, Sym("TickPin", EmitTickPin(s)), 10);
		ExpectBytes(BattleTickAt, 0xFF, 0x74, 0x24, 0x08, 0x8B, 0x4C, 0x24, 0x10);
		PutJmp(BattleTickAt, Sym("BattleTickPin", EmitBattleTickPin(s)), 8);
		ExpectBytes(DesyncKickAt, 0x8B, 0x8F, 0x74, 0xBE, 0x02, 0x00);
		PutJmp(DesyncKickAt, Sym("BattleNoKick", EmitBattleNoKick(s, log)), 6);
		ExpectBytes(ReportKickAt, 0x55, 0x57, 0x8D, 0x44, 0x24, 0x10);
		PutJmp(ReportKickAt, Sym("ReportNoKick", EmitReportNoKick(s)), 6);
		ExpectBytes(ReportHostKickAt, 0x6A, 0x02, 0x56, 0x8B, 0xCF);
		PutJmp(ReportHostKickAt, Sym("ReportHostKickLog", EmitReportHostKickLog(s, log)), 5);
		ExpectBytes(ReportLeaveAt, 0x75, 0x09, 0x6A, 0x03, 0x8B, 0xCF);
		PutJmp(ReportLeaveAt, Sym("ReportLeaveLog", EmitReportLeaveLog(s, log)), 6);
		RedirectCall(ResyncNotifyCall, NotifyListeners, Sym("AutoResync", EmitAutoResync(s, log)));
		RedirectCall(ResyncAnswerCall, ResyncAnswer, Sym("ForcedResyncAnswer", EmitForcedResyncAnswer(s, log)));
	}

	// ---- build ---------------------------------------------------------------------------------------------------
	// is the file a build of this mod (any version)? The installer uses it to tell an older build from an unknown DLL
	public static bool IsThisMod(string path) {
		b = File.ReadAllBytes(path);
		ReadHeaders();
		return FindSection(SectionName) >= 0;
	}

	// what a DLL is as an input to Build ("the original game DLL", "the 8-player co-op mod v1.13", ...), or null when this
	// mod doesn't build on it: another game build or mod, or a build of this mod (the installer rebuilds from its backup).
	// supported: the original, or the 8-player version this build was checked with; the installer warns about the rest
	static string Describe(byte[] d, string hash, out bool supported) {
		supported = hash == OriginalSha256 || hash == EightPlayerV113Sha256;
		if (hash == OriginalSha256) return "the original game DLL";
		b = d;
		ReadHeaders();
		if (FindSection(SectionName) >= 0 || FindSection(EightPlayerSection) < 0) return null;
		for (int i = 0; i < EightPlayerKnown.GetLength(0); i++)
			if (EightPlayerKnown[i, 0] == hash) return "the 8-player co-op mod v" + EightPlayerKnown[i, 1];
		string version = EightPlayerVersion();
		if (version == null) return "an unknown version of the 8-player co-op mod";
		return "the 8-player co-op mod v" + version + " (a build this version of Shared Turns doesn't know)";
	}

	// the version the 8-player mod writes into its crash report ("Shogun 2 8-player co-op mod v1.12 crash report", since
	// v1.5; since v1.13 its event log's header "... mod v1.13: game started" comes first, with the same version), read
	// from its section; null when it has none
	static string EightPlayerVersion() {
		int i = FindSection(EightPlayerSection);
		string text = Encoding.ASCII.GetString(b, (int)U32(SecOff(i) + 20), (int)Math.Min(U32(SecOff(i) + 8), U32(SecOff(i) + 16)));
		const string tag = "8-player co-op mod v";
		int at = text.IndexOf(tag, StringComparison.Ordinal);
		if (at < 0) return null;
		int start = at + tag.Length, end = start;
		while (end < text.Length && end - start < 16 && (char.IsDigit(text[end]) || text[end] == '.')) end++;
		return end > start ? text.Substring(start, end - start) : null;
	}

	// for the installer: Describe's name of a file (null: not an input), and whether it is officially supported
	public static string InputName(string path) {
		byte[] d = File.ReadAllBytes(path);
		bool supported;
		return Describe(d, Sha(d), out supported);
	}

	public static bool IsSupported(string path) {
		byte[] d = File.ReadAllBytes(path);
		bool supported;
		Describe(d, Sha(d), out supported);
		return supported;
	}

	public static string Build(string inPath, string outPath) {
		return Build(inPath, outPath, "hybrid");
	}

	public static string Build(string inPath, string outPath, string turnMode) {
		if (turnMode != "hybrid" && turnMode != "simultaneous") throw new Exception("turn mode must be hybrid or simultaneous, not " + turnMode);
		TurnMode = turnMode;
		b = File.ReadAllBytes(inPath);
		SymbolMap.Clear();
		patched.Clear();
		string inHash = Sha(b);
		bool supported;
		BaseName = Describe(b, inHash, out supported);
		if (BaseName == null) throw new Exception("input is neither the original empire.retail.dll this mod was made for nor the 8-player co-op mod built from it (sha256 " + inHash + ")");
		ReadHeaders();
		ReadRelocs();
		bool on8p = FindSection(EightPlayerSection) >= 0;
		// the 8-player mod keeps its data at the end of .data, below ours (a later version accepted here must too)
		int dataSec = FindSection(".data");
		uint dataEnd = SecVa(dataSec) + U32(SecOff(dataSec) + 8);
		if (dataEnd > DataFloor) throw new Exception(string.Format("the input's .data reaches {0:X8}, past this mod's data at {1:X8}", dataEnd, DataFloor));

		var s = new Asm { Va = ImageBase + U32(optOff + 56) };   // the new section goes right after the last one
		crashSectionRva = s.Va - ImageBase;
		hudDataFixes = new List<DataFix>();
		uint log = Sym("Log", EmitLog(s));
		ApplyGroupTurns(s, log);
		ApplyNodeGuards(s, log);
		if (!on8p) ApplyDesyncFixes(s, log);   // the 8-player mod has its own at these sites
		Sym("LogData", s.Here);
		EmitLogData(s);
		Sym("HudData", s.Here);
		EmitHudData(s);
		if (on8p) CheckReentries();
		AddSection(SectionName, s.Bytes);
		Sym("DataFloor", DataFloor);   // for re\build\compat.py: this mod's .data starts here

		File.WriteAllBytes(outPath, b);
		return string.Format("patched ({0}, {5} turns{6}): {1} at {2:X8}, {3} bytes; output sha256 {4}", BaseName, SectionName, s.Va, s.Bytes.Count, Sha(b), TurnMode,
			Diagnostics ? ", DIAGNOSTICS BUILD" : "");
	}
}
