// vmp-fusion: the VMENTER parser for every VMProtect 3.x VM (3.0 - 3.5 and 3.6 - 3.11), x86 and x64.
//
// NoVmp's parse_vmenter (subroutines.cpp) reads a VMProtect 3.0 - 3.5 entry by its shape: a clean run of PUSH r /
// PUSHF ended by the relocation load, then MOV r, imm self-references and a rolling-key dispatch. From 3.6 on the
// entry is different (README.md, "VMProtect 3.6 - 3.11"): part of the context is stored with MOV [RSP + off], r over
// the slots of the pushed VIP and return address, the relocation delta may be stored the same way, the bytecode is
// fetched one byte at a time and the handler comes from a table of 32-bit offsets (LEA r, [table]).
//
// This parser does not match shapes. It interprets the entry abstractly, instruction by instruction, from the
// PUSH imm32 to the dispatch (JMP r / RET), following JMP / CALL rel32 as NoVmp's deobfuscator does. Each register
// and stack slot holds one of: an unknown value, the original value of a native register, a constant (the image is
// taken at its preferred base, so the relocation delta is 0), an offset from the entry RSP, or the saved flags.
// The junk VMProtect interleaves only writes dead registers, which become unknown and are never read back. At the
// dispatch it reads off what the lifters need:
//   - the context: what each slot between VSP and the entry RSP holds (register, flags, relocation delta);
//   - VSP (the register left pointing at the context), VIP (the base of the bytecode fetch) and its direction;
//   - the decrypted bytecode start, the handler table (3.6+) and the first handler, all concrete;
//   - the family: "3.6-3.11" when the dispatch goes through a table, "3.0-3.5" otherwise.
// It reads the image as a file: give it the unpacked image when the protection packed the VM sections.
#pragma once
#include "pe_view.hpp"

#include <optional>
#include <string>
#include <vector>

namespace vmpfuse
{
	struct vmenter_slot
	{
		int32_t offset = 0;   // from VSP, in bytes
		std::string what;     // "rax".."r15" / "eax".."edi", "flags", "reloc", "retaddr", "vip_enc", "0x..." (constant), "?"
	};

	struct vmenter_info
	{
		bool ok = false;           // the dispatch was reached with VSP, VIP and the first handler known
		std::string error;
		std::string family;        // "3.0-3.5", "3.6-3.11" or "" (unknown)
		std::string dispatch;      // "table" (3.6+) or "computed" (3.0 - 3.5: rolling key, offset added to a register)
		uint32_t vmenter_rva = 0;
		uint32_t vip_encrypted = 0;
		std::string vsp, vip;      // register names
		int vip_direction = 0;     // +1 forward, -1 backward
		std::optional<uint64_t> vip_entry;      // VA of the first bytecode byte the VM reads (decrypted VIP)
		std::optional<uint64_t> handler_table;  // VA of the table of handler offsets (3.6+)
		std::optional<uint64_t> first_handler;  // VA the dispatch jumps to
		std::string first_handler_section;
		std::vector<vmenter_slot> context;      // from VSP up to the entry RSP
		std::vector<std::string> missing;       // native registers absent from the context
		unsigned context_stores = 0;            // MOV [RSP + off], r of an original register (3.6+ style)
		unsigned instructions = 0;              // interpreted, junk included

		std::string to_json( const pe_view& pe ) const;
	};

	vmenter_info parse_vmenter_any( const pe_view& pe, uint32_t vmenter_rva );
}
