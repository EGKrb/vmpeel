// vmp-fusion: the VMENTER parser for VMProtect 3.0 - 3.12, x86 and x64 (see vmenter.hpp).
#include "vmenter.hpp"

#include <capstone/capstone.h>

#include <cstdlib>
#include <map>
#include <sstream>

#ifndef _MSC_VER
// MSVC byte-swap intrinsics, as the GCC/Clang builtins (used by the BSWAP case below).
#define _byteswap_uint64 __builtin_bswap64
#define _byteswap_ulong  __builtin_bswap32
#endif

namespace vmpfuse
{
	namespace
	{
		// ---- registers: the 16 GPRs in encoding order, and how each capstone register maps on them ----

		struct reg_part
		{
			int idx = -1;      // 0 = rax ... 15 = r15
			unsigned off = 0;  // bit offset (8 for ah, ch, dh, bh)
			unsigned size = 0; // bytes
		};

		const x86_reg gpr_family[ 16 ][ 5 ] = {
			{ X86_REG_RAX, X86_REG_EAX, X86_REG_AX, X86_REG_AL, X86_REG_AH },
			{ X86_REG_RCX, X86_REG_ECX, X86_REG_CX, X86_REG_CL, X86_REG_CH },
			{ X86_REG_RDX, X86_REG_EDX, X86_REG_DX, X86_REG_DL, X86_REG_DH },
			{ X86_REG_RBX, X86_REG_EBX, X86_REG_BX, X86_REG_BL, X86_REG_BH },
			{ X86_REG_RSP, X86_REG_ESP, X86_REG_SP, X86_REG_SPL, X86_REG_INVALID },
			{ X86_REG_RBP, X86_REG_EBP, X86_REG_BP, X86_REG_BPL, X86_REG_INVALID },
			{ X86_REG_RSI, X86_REG_ESI, X86_REG_SI, X86_REG_SIL, X86_REG_INVALID },
			{ X86_REG_RDI, X86_REG_EDI, X86_REG_DI, X86_REG_DIL, X86_REG_INVALID },
			{ X86_REG_R8, X86_REG_R8D, X86_REG_R8W, X86_REG_R8B, X86_REG_INVALID },
			{ X86_REG_R9, X86_REG_R9D, X86_REG_R9W, X86_REG_R9B, X86_REG_INVALID },
			{ X86_REG_R10, X86_REG_R10D, X86_REG_R10W, X86_REG_R10B, X86_REG_INVALID },
			{ X86_REG_R11, X86_REG_R11D, X86_REG_R11W, X86_REG_R11B, X86_REG_INVALID },
			{ X86_REG_R12, X86_REG_R12D, X86_REG_R12W, X86_REG_R12B, X86_REG_INVALID },
			{ X86_REG_R13, X86_REG_R13D, X86_REG_R13W, X86_REG_R13B, X86_REG_INVALID },
			{ X86_REG_R14, X86_REG_R14D, X86_REG_R14W, X86_REG_R14B, X86_REG_INVALID },
			{ X86_REG_R15, X86_REG_R15D, X86_REG_R15W, X86_REG_R15B, X86_REG_INVALID },
		};
		const char* const names64[ 16 ] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
											"r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
		const char* const names32[ 8 ] = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi" };
		constexpr int SP = 4;

		reg_part part_of( unsigned reg )
		{
			static const unsigned sizes[ 5 ] = { 8, 4, 2, 1, 1 };
			for ( int i = 0; i < 16; i++ )
				for ( int j = 0; j < 5; j++ )
					if ( gpr_family[ i ][ j ] != X86_REG_INVALID && unsigned( gpr_family[ i ][ j ] ) == reg )
						return { i, j == 4 ? 8u : 0u, sizes[ j ] };
			return {};
		}

		uint64_t mask( unsigned bytes ) { return bytes >= 8 ? ~0ull : ( 1ull << ( bytes * 8 ) ) - 1; }
		uint64_t sext( uint64_t v, unsigned from ) { unsigned s = 64 - from * 8; return from >= 8 ? v : uint64_t( int64_t( v << s ) >> s ); }

		// ---- abstract values ----

		enum class vk : uint8_t { unk, orig, cnst, sp, flags };
		struct val
		{
			vk k = vk::unk;
			uint64_t v = 0; // orig: register index, cnst: value, sp: offset from the entry RSP (two's complement)
			bool operator==( const val& o ) const { return k == o.k && v == o.v; }
		};
		val unk() { return {}; }
		val cnst( uint64_t v ) { return { vk::cnst, v }; }
		val spv( int64_t off ) { return { vk::sp, uint64_t( off ) }; }

		struct location // where a memory operand points
		{
			enum { none, stack, image } kind = none;
			int64_t off = 0;  // stack
			uint64_t va = 0;  // image (constant address)
		};

		struct machine
		{
			const pe_view& pe;
			bool x64;
			unsigned n; // native size
			val r[ 16 ];
			std::map<int64_t, val> stack; // native-aligned slots, keyed by offset from the entry RSP

			// what the parse reads off
			struct fetch { uint64_t va; unsigned size; int base; bool indexed; unsigned scale; };
			std::vector<fetch> fetches;
			std::optional<uint64_t> table;
			unsigned context_stores = 0;
			std::vector<int64_t> sp_copies; // RSP values copied to another register by MOV r, RSP (VSP candidates)

			machine( const pe_view& p ) : pe( p ), x64( p.pe64 ), n( p.pe64 ? 8 : 4 )
			{
				for ( int i = 0; i < 16; i++ ) r[ i ] = { vk::orig, uint64_t( i ) };
				r[ SP ] = spv( 0 );
			}

			val get( unsigned reg )
			{
				reg_part p = part_of( reg );
				if ( p.idx < 0 || ( !x64 && p.idx >= 8 ) ) return unk();
				const val& v = r[ p.idx ];
				if ( p.size == n ) return v;
				if ( v.k == vk::cnst ) return cnst( ( v.v >> p.off ) & mask( p.size ) );
				return unk();
			}

			void set( unsigned reg, val v )
			{
				reg_part p = part_of( reg );
				if ( p.idx < 0 ) return;
				val& d = r[ p.idx ];
				if ( p.size == n ) { d = v.k == vk::cnst ? cnst( v.v & mask( n ) ) : v; return; }
				if ( x64 && p.size == 4 ) { d = v.k == vk::cnst ? cnst( v.v & 0xffffffff ) : unk(); return; } // zero-extends
				if ( d.k == vk::cnst && v.k == vk::cnst )
				{
					uint64_t m = mask( p.size ) << p.off;
					d = cnst( ( d.v & ~m ) | ( ( v.v << p.off ) & m ) );
				}
				else d = unk();
			}

			static int64_t slot_of( int64_t off, unsigned n ) { int64_t k = off % int64_t( n ); return off - ( k < 0 ? k + n : k ); }

			val read_stack( int64_t off, unsigned size )
			{
				int64_t k = slot_of( off, n );
				auto it = stack.find( k );
				if ( it == stack.end() ) return unk();
				if ( off == k && size == n ) return it->second;
				if ( it->second.k == vk::cnst && uint64_t( off - k ) + size <= n )
					return cnst( ( it->second.v >> ( ( off - k ) * 8 ) ) & mask( size ) );
				return unk();
			}

			void write_stack( int64_t off, unsigned size, val v )
			{
				int64_t k = slot_of( off, n );
				if ( off == k && size == n ) { stack[ k ] = v.k == vk::cnst ? cnst( v.v & mask( n ) ) : v; return; }
				auto it = stack.find( k );
				if ( uint64_t( off - k ) + size <= n && it != stack.end() && it->second.k == vk::cnst && v.k == vk::cnst )
				{
					uint64_t m = mask( size ) << ( ( off - k ) * 8 );
					it->second = cnst( ( it->second.v & ~m ) | ( ( v.v << ( ( off - k ) * 8 ) ) & m ) );
					return;
				}
				stack[ k ] = unk();
				if ( uint64_t( off - k ) + size > n ) stack[ k + n ] = unk();
			}

			val read_image( uint64_t va, unsigned size )
			{
				if ( va < pe.image_base || va - pe.image_base > 0xffffffffull ) return unk();
				const uint8_t* p = pe.ptr( uint32_t( va - pe.image_base ), size );
				if ( !p ) return unk();
				uint64_t v = 0;
				std::memcpy( &v, p, size );
				return cnst( v );
			}

			location locate( const cs_insn& ins, const cs_x86_op& op )
			{
				location l;
				if ( op.mem.segment != X86_REG_INVALID ) return l; // fs: / gs:
				val b = cnst( 0 ), x = cnst( 0 );
				if ( op.mem.base == X86_REG_RIP || op.mem.base == X86_REG_EIP ) b = cnst( ins.address + ins.size );
				else if ( op.mem.base != X86_REG_INVALID ) b = get( op.mem.base );
				if ( op.mem.index != X86_REG_INVALID ) x = get( op.mem.index );
				if ( b.k == vk::sp && op.mem.index == X86_REG_INVALID )
				{
					l.kind = location::stack;
					l.off = int64_t( b.v ) + op.mem.disp;
				}
				else if ( b.k == vk::cnst && x.k == vk::cnst )
				{
					l.kind = location::image;
					l.va = ( b.v + x.v * uint64_t( op.mem.scale ? op.mem.scale : 1 ) + uint64_t( op.mem.disp ) ) & mask( n );
				}
				return l;
			}

			val read_op( const cs_insn& ins, const cs_x86_op& op, bool record = true )
			{
				switch ( op.type )
				{
					case X86_OP_REG: return get( op.reg );
					case X86_OP_IMM: return cnst( uint64_t( op.imm ) & mask( op.size ? op.size : n ) );
					case X86_OP_MEM:
					{
						location l = locate( ins, op );
						if ( l.kind == location::stack ) return read_stack( l.off, op.size );
						if ( l.kind != location::image ) return unk();
						if ( record )
						{
							int base = op.mem.base == X86_REG_INVALID ? -1 : part_of( op.mem.base ).idx;
							bool indexed = op.mem.index != X86_REG_INVALID;
							fetches.push_back( { l.va, op.size, base, indexed, unsigned( op.mem.scale ) } );
							// a table of 32-bit handler offsets: [table + opcode * 4], the table a constant (3.6+)
							if ( indexed && op.mem.scale == 4 && op.size == 4 && op.mem.base != X86_REG_INVALID )
							{
								val b = get( op.mem.base );
								if ( b.k == vk::cnst ) table = ( b.v + uint64_t( op.mem.disp ) ) & mask( n );
							}
						}
						return read_image( l.va, op.size );
					}
					default: return unk();
				}
			}

			void write_op( const cs_insn& ins, const cs_x86_op& op, val v )
			{
				if ( op.type == X86_OP_REG ) set( op.reg, v );
				else if ( op.type == X86_OP_MEM )
				{
					location l = locate( ins, op );
					if ( l.kind == location::stack )
					{
						if ( v.k == vk::orig && op.size == n ) context_stores++;
						write_stack( l.off, op.size, v );
					}
				}
			}

			void push( val v, unsigned size )
			{
				val& s = r[ SP ];
				if ( s.k != vk::sp ) return; // RSP left the entry stack (the VM's register area): not tracked
				s.v -= size;
				write_stack( int64_t( s.v ), size, v );
			}

			val pop( unsigned size )
			{
				val& s = r[ SP ];
				if ( s.k != vk::sp ) return unk();
				val v = read_stack( int64_t( s.v ), size );
				s.v += size;
				return v;
			}

			// every register the instruction writes (explicitly or not) becomes unknown
			void clobber( csh cs, const cs_insn& ins )
			{
				cs_regs rd, wr;
				uint8_t nrd = 0, nwr = 0;
				if ( cs_regs_access( cs, &ins, rd, &nrd, wr, &nwr ) == CS_ERR_OK )
					for ( uint8_t i = 0; i < nwr; i++ )
					{
						reg_part p = part_of( wr[ i ] );
						if ( p.idx >= 0 ) r[ p.idx ] = unk();
					}
				const cs_x86& x = ins.detail->x86;
				for ( uint8_t i = 0; i < x.op_count; i++ )
					if ( x.operands[ i ].type == X86_OP_MEM && ( x.operands[ i ].access & CS_AC_WRITE ) )
					{
						location l = locate( ins, x.operands[ i ] );
						if ( l.kind == location::stack ) write_stack( l.off, x.operands[ i ].size, unk() );
					}
			}
		};

		val binop( unsigned id, val a, val b, unsigned size )
		{
			if ( a.k == vk::sp && b.k == vk::cnst && size >= 4 )
			{
				if ( id == X86_INS_ADD ) return spv( int64_t( a.v + b.v ) );
				if ( id == X86_INS_SUB ) return spv( int64_t( a.v - b.v ) );
			}
			if ( a.k != vk::cnst || b.k != vk::cnst ) return unk();
			uint64_t m = mask( size ), r;
			switch ( id )
			{
				case X86_INS_ADD: r = a.v + b.v; break;
				case X86_INS_SUB: r = a.v - b.v; break;
				case X86_INS_XOR: r = a.v ^ b.v; break;
				case X86_INS_OR: r = a.v | b.v; break;
				case X86_INS_AND: r = a.v & b.v; break;
				default: return unk();
			}
			return cnst( r & m );
		}

		val shift( unsigned id, val a, val c, unsigned size )
		{
			if ( a.k != vk::cnst || c.k != vk::cnst ) return unk();
			unsigned bits = size * 8;
			unsigned cnt = unsigned( c.v ) & ( size == 8 ? 63 : 31 );
			uint64_t m = mask( size ), v = a.v & m;
			if ( cnt == 0 ) return cnst( v );
			switch ( id )
			{
				case X86_INS_SHL: case X86_INS_SAL: return cnst( cnt >= bits ? 0 : ( v << cnt ) & m );
				case X86_INS_SHR: return cnst( cnt >= bits ? 0 : v >> cnt );
				case X86_INS_SAR: return cnst( uint64_t( int64_t( sext( v, size ) ) >> std::min( cnt, 63u ) ) & m );
				case X86_INS_ROL: cnt %= bits; return cnst( cnt ? ( ( v << cnt ) | ( v >> ( bits - cnt ) ) ) & m : v );
				case X86_INS_ROR: cnt %= bits; return cnst( cnt ? ( ( v >> cnt ) | ( v << ( bits - cnt ) ) ) & m : v );
				default: return unk();
			}
		}

		std::string hexs( uint64_t v ) { return hex( v ); }
	}

	vmenter_info parse_vmenter_any( const pe_view& pe, uint32_t vmenter_rva )
	{
		vmenter_info info;
		info.vmenter_rva = vmenter_rva;

		csh cs;
		if ( cs_open( CS_ARCH_X86, pe.pe64 ? CS_MODE_64 : CS_MODE_32, &cs ) != CS_ERR_OK )
		{
			info.error = "capstone cannot be opened";
			return info;
		}
		cs_option( cs, CS_OPT_DETAIL, CS_OPT_ON );
		cs_insn* ins = cs_malloc( cs );

		machine m( pe );
		const unsigned n = m.n;
		uint64_t va = pe.image_base + vmenter_rva;
		std::optional<val> target;
		val vip_enc_val, retaddr_val;
		bool first = true;

		// The entry is a single straight run (jumps and calls are followed) from PUSH imm32 to the dispatch, so the
		// instruction count bounds the walk. Later VMProtect builds interleave more junk between the real steps; the
		// ceiling is generous so a heavier 3.6 - 3.12 entry still reaches its dispatch rather than being abandoned.
		constexpr unsigned max_entry_insns = 60000;
		for ( unsigned step = 0; step < max_entry_insns && !target; step++ )
		{
			const uint8_t* code = pe.ptr( uint32_t( va - pe.image_base ), 1 );
			if ( !code ) { info.error = "the entry leaves the image at " + hexs( va ); break; }
			size_t avail = 16;
			while ( avail > 1 && !pe.ptr( uint32_t( va - pe.image_base ), uint32_t( avail ) ) ) avail--;
			uint64_t addr = va;
			if ( !cs_disasm_iter( cs, &code, &avail, &addr, ins ) ) { info.error = "cannot decode at " + hexs( va ); break; }
			info.instructions++;
			const cs_x86& x = ins->detail->x86;
			const cs_x86_op* op = x.operands;
			uint64_t next = va + ins->size;

			if ( first )
			{
				first = false;
				if ( ins->id != X86_INS_PUSH || x.op_count != 1 || op[ 0 ].type != X86_OP_IMM )
				{
					info.error = "the VM entry does not start with PUSH imm32";
					break;
				}
				info.vip_encrypted = uint32_t( op[ 0 ].imm );
			}

			switch ( ins->id )
			{
				case X86_INS_NOP: case X86_INS_CMP: case X86_INS_TEST: case X86_INS_BT:
				case X86_INS_STC: case X86_INS_CLC: case X86_INS_CMC: case X86_INS_CLD: case X86_INS_STD:
					break;

				case X86_INS_MOV: case X86_INS_MOVABS:
					if ( op[ 0 ].type == X86_OP_REG && op[ 1 ].type == X86_OP_REG && part_of( op[ 1 ].reg ).idx == SP &&
						 part_of( op[ 0 ].reg ).idx != SP && m.r[ SP ].k == vk::sp && op[ 1 ].size == n )
						m.sp_copies.push_back( int64_t( m.r[ SP ].v ) );
					m.write_op( *ins, op[ 0 ], m.read_op( *ins, op[ 1 ] ) );
					break;
				case X86_INS_MOVZX:
				{
					val v = m.read_op( *ins, op[ 1 ] );
					m.write_op( *ins, op[ 0 ], v.k == vk::cnst ? cnst( v.v & mask( op[ 1 ].size ) ) : unk() );
					break;
				}
				case X86_INS_MOVSX: case X86_INS_MOVSXD:
				{
					val v = m.read_op( *ins, op[ 1 ] );
					m.write_op( *ins, op[ 0 ], v.k == vk::cnst ? cnst( sext( v.v & mask( op[ 1 ].size ), op[ 1 ].size ) & mask( op[ 0 ].size ) ) : unk() );
					break;
				}
				case X86_INS_LEA:
				{
					location l = m.locate( *ins, op[ 1 ] );
					val v = l.kind == location::stack && op[ 0 ].size == n ? spv( l.off )
						: l.kind == location::image ? cnst( l.va & mask( op[ 0 ].size ) ) : unk();
					m.set( op[ 0 ].reg, v );
					break;
				}
				case X86_INS_XCHG:
				{
					val a = m.read_op( *ins, op[ 0 ], false ), b = m.read_op( *ins, op[ 1 ], false );
					m.write_op( *ins, op[ 0 ], b );
					m.write_op( *ins, op[ 1 ], a );
					break;
				}
				case X86_INS_ADD: case X86_INS_SUB: case X86_INS_XOR: case X86_INS_OR: case X86_INS_AND:
				{
					val v;
					if ( ( ins->id == X86_INS_XOR || ins->id == X86_INS_SUB ) && op[ 0 ].type == X86_OP_REG &&
						 op[ 1 ].type == X86_OP_REG && op[ 0 ].reg == op[ 1 ].reg )
						v = cnst( 0 );
					else
						v = binop( ins->id, m.read_op( *ins, op[ 0 ] ), m.read_op( *ins, op[ 1 ] ), op[ 0 ].size );
					m.write_op( *ins, op[ 0 ], v );
					break;
				}
				case X86_INS_NOT: case X86_INS_NEG: case X86_INS_INC: case X86_INS_DEC:
				{
					val v = m.read_op( *ins, op[ 0 ] );
					if ( v.k == vk::cnst )
					{
						uint64_t r = ins->id == X86_INS_NOT ? ~v.v : ins->id == X86_INS_NEG ? 0 - v.v
							: ins->id == X86_INS_INC ? v.v + 1 : v.v - 1;
						v = cnst( r & mask( op[ 0 ].size ) );
					}
					else if ( v.k == vk::sp && ( ins->id == X86_INS_INC || ins->id == X86_INS_DEC ) && op[ 0 ].size == n )
						v = spv( int64_t( v.v ) + ( ins->id == X86_INS_INC ? 1 : -1 ) );
					else v = unk();
					m.write_op( *ins, op[ 0 ], v );
					break;
				}
				case X86_INS_SHL: case X86_INS_SAL: case X86_INS_SHR: case X86_INS_SAR: case X86_INS_ROL: case X86_INS_ROR:
				{
					val c = x.op_count > 1 ? m.read_op( *ins, op[ 1 ] ) : cnst( 1 );
					m.write_op( *ins, op[ 0 ], shift( ins->id, m.read_op( *ins, op[ 0 ] ), c, op[ 0 ].size ) );
					break;
				}
				case X86_INS_BSWAP:
				{
					val v = m.read_op( *ins, op[ 0 ] );
					if ( v.k == vk::cnst && op[ 0 ].size >= 4 )
						v = cnst( op[ 0 ].size == 8 ? _byteswap_uint64( v.v ) : _byteswap_ulong( uint32_t( v.v ) ) );
					else v = unk();
					m.write_op( *ins, op[ 0 ], v );
					break;
				}
				case X86_INS_CDQE: case X86_INS_CWDE: case X86_INS_CBW:
				{
					unsigned from = ins->id == X86_INS_CDQE ? 4 : ins->id == X86_INS_CWDE ? 2 : 1;
					val v = m.get( from == 4 ? X86_REG_EAX : from == 2 ? X86_REG_AX : X86_REG_AL );
					unsigned reg = from == 4 ? X86_REG_RAX : from == 2 ? X86_REG_EAX : X86_REG_AX;
					m.set( reg, v.k == vk::cnst ? cnst( sext( v.v, from ) ) : unk() );
					break;
				}

				case X86_INS_PUSH:
				{
					unsigned size = op[ 0 ].type == X86_OP_IMM ? n : op[ 0 ].size;
					val v = m.read_op( *ins, op[ 0 ] );
					if ( op[ 0 ].type == X86_OP_IMM ) v = cnst( uint64_t( op[ 0 ].imm ) & mask( n ) );
					if ( info.instructions == 1 ) vip_enc_val = v;
					m.push( v, size );
					break;
				}
				case X86_INS_POP:
				{
					val v = m.pop( op[ 0 ].size );
					m.write_op( *ins, op[ 0 ], v );
					break;
				}
				case X86_INS_PUSHF: case X86_INS_PUSHFD: case X86_INS_PUSHFQ:
					m.push( { vk::flags, 0 }, n );
					break;
				case X86_INS_POPF: case X86_INS_POPFD: case X86_INS_POPFQ:
					m.pop( n );
					break;

				case X86_INS_CALL:
					if ( op[ 0 ].type != X86_OP_IMM ) { info.error = "indirect call in the VM entry at " + hexs( va ); break; }
					if ( info.instructions == 2 ) retaddr_val = cnst( next & mask( n ) );
					m.push( cnst( next & mask( n ) ), n );
					next = uint64_t( op[ 0 ].imm );
					break;
				case X86_INS_JMP:
					if ( op[ 0 ].type == X86_OP_IMM ) next = uint64_t( op[ 0 ].imm );
					else target = m.read_op( *ins, op[ 0 ] );
					break;
				case X86_INS_RET:
					target = m.pop( n );
					break;

				default:
					// conditional jumps fall through, as in NoVmp's deobfuscator; anything else clobbers what it writes
					if ( cs_insn_group( cs, ins, CS_GRP_JUMP ) ) break;
					m.clobber( cs, *ins );
					break;
			}
			if ( !info.error.empty() ) break;
			va = next;
		}
		cs_free( ins, 1 );
		cs_close( &cs );
		if ( !info.error.empty() ) return info;
		if ( !target ) { info.error = "no dispatch within " + std::to_string( max_entry_insns ) + " instructions"; return info; }

		auto reg_name = [ & ] ( int i ) -> std::string { return pe.pe64 ? names64[ i ] : names32[ i ]; };
		info.context_stores = m.context_stores;

		// VSP: the register left holding a copy of RSP (MOV r, RSP once the context is saved, as NoVmp looks for it);
		// other registers pointing into the entry stack lower down address the VM's register area (LEA r, [VSP - n]).
		// Without such a copy: the highest of the registers pointing into the entry stack.
		int vsp = -1;
		auto copied = [ & ] ( int i ) { return std::find( m.sp_copies.begin(), m.sp_copies.end(), int64_t( m.r[ i ].v ) ) != m.sp_copies.end(); };
		for ( int pass = 0; pass < 2 && vsp < 0; pass++ )
			for ( int i = 0; i < ( pe.pe64 ? 16 : 8 ); i++ )
				if ( i != SP && m.r[ i ].k == vk::sp && ( pass || copied( i ) ) &&
					 ( vsp < 0 || int64_t( m.r[ i ].v ) > int64_t( m.r[ vsp ].v ) ) )
					vsp = i;
		if ( vsp < 0 && m.r[ SP ].k == vk::sp ) vsp = SP;

		// VIP: the base of the last un-indexed fetch from the image (the opcode / encrypted offset read)
		const machine::fetch* vfetch = nullptr;
		for ( auto it = m.fetches.rbegin(); it != m.fetches.rend(); ++it )
			if ( !it->indexed && it->base >= 0 && it->base != SP ) { vfetch = &*it; break; }
		if ( vfetch )
		{
			info.vip = reg_name( vfetch->base );
			const val& fv = m.r[ vfetch->base ];
			if ( fv.k == vk::cnst )
			{
				info.vip_direction = fv.v > vfetch->va ? +1 : -1;
				info.vip_entry = info.vip_direction > 0 ? vfetch->va : vfetch->va + vfetch->size;
			}
		}

		info.handler_table = m.table;
		if ( target->k == vk::cnst )
		{
			info.first_handler = target->v;
			if ( auto* s = pe.section_of( uint32_t( target->v - pe.image_base ) ) ) info.first_handler_section = s->name;
		}
		info.dispatch = m.table ? "table" : "computed";
		if ( info.first_handler ) info.family = m.table ? vm_family_table : vm_family_computed;

		// The context: every slot from VSP up to the entry RSP
		if ( vsp >= 0 )
		{
			info.vsp = reg_name( vsp );
			int64_t base = int64_t( m.r[ vsp ].v );
			bool seen[ 16 ] = {};
			bool flags = false;
			for ( int64_t off = base; off < 0; off += n )
			{
				val v = m.read_stack( off, n );
				std::string what = "?";
				if ( v.k == vk::orig ) { what = reg_name( int( v.v ) ); seen[ v.v ] = true; }
				else if ( v.k == vk::flags ) { what = "flags"; flags = true; }
				else if ( v.k == vk::cnst )
				{
					if ( off == -int64_t( n ) && v == vip_enc_val ) what = "vip_enc";
					else if ( off == -2 * int64_t( n ) && v == retaddr_val ) what = "retaddr";
					else if ( v.v == 0 || v.v == ( pe.image_base & mask( n ) ) ) what = "reloc"; // delta 0 / base at the preferred base
					else what = hexs( v.v );
				}
				info.context.push_back( { int32_t( off - base ), what } );
			}
			for ( int i = 0; i < ( pe.pe64 ? 16 : 8 ); i++ )
				if ( i != SP && !seen[ i ] ) info.missing.push_back( reg_name( i ) );
			if ( !flags ) info.missing.push_back( "flags" );
		}

		if ( vsp < 0 ) info.error = "no VSP register at the dispatch";
		else if ( info.vip.empty() ) info.error = "no bytecode fetch (VIP) before the dispatch";
		else if ( !info.first_handler ) info.error = "the first handler is not a constant";
		info.ok = info.error.empty();
		return info;
	}

	std::string vmenter_info::to_json( const pe_view& pe ) const
	{
		std::ostringstream js;
		auto opt = [ & ] ( const char* k, const std::optional<uint64_t>& v )
		{
			if ( v ) js << ",\"" << k << "\":\"" << hex( *v ) << "\",\"" << k << "_rva\":\"" << hex( *v - pe.image_base ) << "\"";
		};
		js << "{\"vmenter_rva\":\"" << hex( vmenter_rva ) << "\",\"ok\":" << ( ok ? "true" : "false" );
		if ( !error.empty() ) js << ",\"error\":" << json_str( error );
		js << ",\"family\":" << json_str( family ) << ",\"dispatch\":" << json_str( dispatch )
		   << ",\"vip_encrypted\":\"" << hex( vip_encrypted ) << "\",\"vsp\":" << json_str( vsp )
		   << ",\"vip\":" << json_str( vip ) << ",\"vip_direction\":" << vip_direction;
		opt( "vip_entry", vip_entry );
		opt( "handler_table", handler_table );
		opt( "first_handler", first_handler );
		if ( !first_handler_section.empty() ) js << ",\"first_handler_section\":" << json_str( first_handler_section );
		js << ",\"context_stores\":" << context_stores << ",\"instructions\":" << instructions << ",\"context\":[";
		for ( size_t i = 0; i < context.size(); i++ )
			js << ( i ? "," : "" ) << "{\"offset\":" << context[ i ].offset << ",\"value\":" << json_str( context[ i ].what ) << "}";
		js << "],\"missing\":[";
		for ( size_t i = 0; i < missing.size(); i++ ) js << ( i ? "," : "" ) << json_str( missing[ i ] );
		js << "]}";
		return js.str();
	}
}
