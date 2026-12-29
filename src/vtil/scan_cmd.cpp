// vmp-fusion `scan`: the VM entries of a VMProtect-protected image, for every engine.
//
//   vmpfuse-vtil scan <image> [-json]
//
// The discovery is NoVmp's (main.cpp of NoVmp, Can Boluk, GPL-3.0), moved here over pe_view so that it reads PE32
// and PE32+ from either build. Each entry gives what each engine takes:
//   NoVmp  -vms <vmenter_rva>        MogVMP --vmenter <mog_vmenter_va>: the jmp to the VMENTER (site), or the
//                                    VMENTER itself for a call site (`vmpfuse-vtil mog` picks it, see mog_cmd.cpp)
//   thresh --rva <function begin, from .pdata, else the site>
// and the VMProtect family of the entry ("3.0-3.5" / "3.6-3.12", from the VMENTER parser, vmenter.cpp): the
// vmpfuse driver sends 3.6 - 3.12 VMs to the dynamic engine, NoVmp and MogVMP handling 3.0 - 3.5 only.
// The discovery pattern (push imm32; call rel32) is the same from 3.0 to 3.12; a JMP stub in front of the PUSH, or
// a PUSH not directly followed by the CALL, is accepted when the VMENTER parser reads the entry (see below).
#include "pe_view.hpp"
#include "vmenter.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <optional>
#include <string>

namespace vmpfuse
{
	namespace
	{
		// Up to this many JMP rel32 / rel8 hops between the site's target and the PUSH imm32 of the VMENTER
		constexpr int max_stub_hops = 4;

		// the PUSH imm32 a stub of JMPs leads to, from rva (itself when it is one); every hop in an executable section
		std::optional<uint32_t> push_behind_jmps( const pe_view& pe, uint32_t rva, std::vector<uint32_t>& hops )
		{
			for ( int i = 0; i <= max_stub_hops; i++ )
			{
				auto* s = pe.section_of( rva );
				const uint8_t* t = pe.ptr( rva, 5 );
				if ( !s || !s->executable() || !t ) return std::nullopt;
				if ( t[ 0 ] == 0x68 ) return rva;
				hops.push_back( rva );
				if ( t[ 0 ] == 0xE9 ) { int32_t rel; std::memcpy( &rel, t + 1, 4 ); rva = uint32_t( rva + 5 + int64_t( rel ) ); }
				else if ( t[ 0 ] == 0xEB ) rva = uint32_t( rva + 2 + int8_t( t[ 1 ] ) );
				else return std::nullopt;
			}
			return std::nullopt;
		}
	}

	// Besides the classic stub (the target is `push imm32; call rel32`, taken on its bytes as NoVmp does), the target
	// may be a JMP stub in front of the PUSH, or the PUSH may be followed by something else than the CALL (a JMP, junk):
	// such a candidate is kept only when the VMENTER parser (vmenter.cpp) reads it to a dispatch with a VSP, a VIP
	// and a constant first handler, so arbitrary code that starts with a PUSH imm32 is not reported.
	std::vector<vm_entry> discover_vm_entries( const pe_view& pe )
	{
		std::vector<vm_entry> out;
		std::vector<uint32_t> stub_hops; // the JMPs of the stubs followed: not sites themselves
		for ( auto& scn : pe.sections )
		{
			if ( !scn.executable() ) continue;
			uint32_t len = std::min( scn.rawsize, scn.vsize ? scn.vsize : scn.rawsize );
			if ( len < 11 || uint64_t( scn.raw ) + len > pe.bytes.size() ) continue;
			const uint8_t* begin = pe.bytes.data() + scn.raw;
			for ( uint32_t i = 0; i + 10 < len; i++ )
			{
				const uint8_t* it = begin + i;
				// [JMP rel32] (mid-routine) or [CALL rel32]
				bool mid;
				if ( it[ 0 ] == 0xE9 ) mid = true;
				else if ( it[ 0 ] == 0xE8 ) mid = false;
				else continue;
				int32_t rel;
				std::memcpy( &rel, it + 1, 4 );
				uint32_t site = scn.va + i;
				uint32_t target = uint32_t( site + 5 + int64_t( rel ) );

				// the target is in another, executable section
				auto* tscn = pe.section_of( target );
				if ( !tscn || tscn == &scn || !tscn->executable() ) continue;

				// and is a VMENTER: push imm32; call rel32
				uint32_t vmenter = target;
				const uint8_t* t = pe.ptr( target, 6 );
				if ( !t || t[ 0 ] != 0x68 || t[ 5 ] != 0xE8 )
				{
					// or a variant of it, kept only when the VMENTER parser reads it to its dispatch
					std::vector<uint32_t> hops;
					auto push = push_behind_jmps( pe, target, hops );
					if ( !push || !parse_vmenter_any( pe, *push ).ok ) continue;
					vmenter = *push;
					stub_hops.insert( stub_hops.end(), hops.begin(), hops.end() );
				}

				vm_entry e;
				e.site_rva = site;
				e.vmenter_rva = vmenter;
				e.mid_routine = mid;
				e.function = pe.function_of( site );
				out.push_back( e );
			}
		}
		// a JMP of a stub, in another section than the PUSH it leads to, matches as a site of its own: drop it
		if ( !stub_hops.empty() )
			out.erase( std::remove_if( out.begin(), out.end(), [ & ] ( const vm_entry& e )
						   { return std::find( stub_hops.begin(), stub_hops.end(), e.site_rva ) != stub_hops.end(); } ),
					   out.end() );
		return out;
	}

	int scan_main( int argc, const char** argv )
	{
		if ( argc < 2 )
		{
			std::fprintf( stderr, "usage: vmpfuse-vtil scan <image> [-json]\n" );
			return 2;
		}
		bool json = argc > 2 && !std::strcmp( argv[ 2 ], "-json" );
		pe_view pe( pe_view::read_file( argv[ 1 ] ) );
		auto entries = discover_vm_entries( pe );
		std::vector<vmenter_info> parsed;
		for ( auto& e : entries ) parsed.push_back( parse_vmenter_any( pe, e.vmenter_rva ) );

		if ( json )
		{
			std::printf( "{\"arch\":\"%s\",\"image_base\":\"%s\",\"entry_rva\":\"%s\",\"sections\":[", pe.arch(),
						 hex( pe.image_base ).c_str(), hex( pe.entry_rva ).c_str() );
			for ( size_t i = 0; i < pe.sections.size(); i++ )
			{
				auto& s = pe.sections[ i ];
				std::printf( "%s{\"name\":%s,\"rva\":\"%s\",\"vsize\":\"%s\",\"raw\":\"%s\",\"rawsize\":\"%s\",\"exec\":%s}",
							 i ? "," : "", json_str( s.name ).c_str(), hex( s.va ).c_str(), hex( s.vsize ).c_str(),
							 hex( s.raw ).c_str(), hex( s.rawsize ).c_str(), s.executable() ? "true" : "false" );
			}
			std::printf( "],\"vm_entries\":[" );
			for ( size_t i = 0; i < entries.size(); i++ )
			{
				auto& e = entries[ i ];
				std::printf( "%s{\"site_rva\":\"%s\",\"vmenter_rva\":\"%s\",\"vmenter_va\":\"%s\",\"kind\":\"%s\",\"mog_vmenter_va\":\"%s\"",
							 i ? "," : "", hex( e.site_rva ).c_str(), hex( e.vmenter_rva ).c_str(),
							 hex( pe.image_base + e.vmenter_rva ).c_str(), e.mid_routine ? "jmp" : "call",
							 hex( pe.image_base + ( e.mid_routine ? e.site_rva : e.vmenter_rva ) ).c_str() );
				std::printf( ",\"family\":%s,\"vmenter_parsed\":%s", json_str( parsed[ i ].family ).c_str(),
							 parsed[ i ].ok ? "true" : "false" );
				if ( e.function )
					std::printf( ",\"function_rva\":\"%s\",\"function_size\":\"%s\"", hex( e.function->first ).c_str(),
								 hex( e.function->second - e.function->first ).c_str() );
				std::printf( "}" );
			}
			std::printf( "]}\n" );
			return 0;
		}

		std::printf( "%s image, base %s, %zu section(s)\n", pe.arch(), hex( pe.image_base ).c_str(), pe.sections.size() );
		for ( auto& s : pe.sections )
			std::printf( "  %-8s rva %-10s vsize %-10s %s\n", s.name.c_str(), hex( s.va ).c_str(), hex( s.vsize ).c_str(),
						 s.executable() ? "exec" : "" );
		std::printf( "%zu VM entr%s (VMProtect 3.x VMENTER pattern)\n", entries.size(), entries.size() == 1 ? "y" : "ies" );
		for ( size_t i = 0; i < entries.size(); i++ )
		{
			auto& e = entries[ i ];
			std::string fn = e.function ? ", function " + hex( e.function->first ) : "";
			std::printf( "  %s at rva %s -> vmenter rva %s (va %s)%s, VMProtect %s\n", e.mid_routine ? "jmp " : "call",
						 hex( e.site_rva ).c_str(), hex( e.vmenter_rva ).c_str(), hex( pe.image_base + e.vmenter_rva ).c_str(),
						 fn.c_str(), parsed[ i ].family.empty() ? "?" : parsed[ i ].family.c_str() );
		}
		return 0;
	}
}
