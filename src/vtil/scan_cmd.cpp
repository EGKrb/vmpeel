// vmp-fusion `scan`: the VM entries of a VMProtect-protected image, for every engine.
//
//   vmpfuse-vtil scan <image> [-json]
//
// The discovery is NoVmp's (main.cpp of NoVmp, Can Boluk, GPL-3.0), moved here over pe_view so that it reads PE32
// and PE32+ from either build. Each entry gives what each engine takes:
//   NoVmp  -vms <vmenter_rva>        MogVMP --vmenter <mog_vmenter_va>: the jmp to the VMENTER (site), or the
//                                    VMENTER itself for a call site (`vmpfuse-vtil mog` picks it, see mog_cmd.cpp)
//   thresh --rva <function begin, from .pdata, else the site>
// and the VMProtect family of the entry ("3.0-3.5" / "3.6-3.11", from the VMENTER parser, vmenter.cpp): the
// vmpfuse driver sends 3.6 - 3.11 VMs to the dynamic engine, NoVmp and MogVMP handling 3.0 - 3.5 only.
// The discovery pattern (push imm32; call rel32) is the same from 3.0 to 3.11.
#include "pe_view.hpp"
#include "vmenter.hpp"

#include <cstdio>
#include <cstring>
#include <string>

namespace vmpfuse
{
	std::vector<vm_entry> discover_vm_entries( const pe_view& pe )
	{
		std::vector<vm_entry> out;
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
				const uint8_t* t = pe.ptr( target, 6 );
				if ( !t || t[ 0 ] != 0x68 || t[ 5 ] != 0xE8 ) continue;

				vm_entry e;
				e.site_rva = site;
				e.vmenter_rva = target;
				e.mid_routine = mid;
				e.function = pe.function_of( site );
				out.push_back( e );
			}
		}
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
