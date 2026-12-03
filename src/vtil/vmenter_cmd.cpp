// vmp-fusion `vmenter`: the layout of each VM entry, for VMProtect 3.0 - 3.11 (vmenter.cpp).
//
//   vmpfuse-vtil vmenter <image> [-vms rva...] [-json]
//
// Without -vms, the entries are the shared discovery's (scan_cmd.cpp). Either build reads x86 and x64 images.
#include "vmenter.hpp"

#include <cstdio>
#include <cstring>
#include <cstdlib>

namespace vmpfuse
{
	int vmenter_main( int argc, const char** argv )
	{
		const char* image = nullptr;
		bool json = false;
		std::vector<uint32_t> rvas;
		for ( int i = 1; i < argc; )
		{
			if ( !std::strcmp( argv[ i ], "-json" ) ) { json = true; i++; }
			else if ( !std::strcmp( argv[ i ], "-vms" ) )
			{
				while ( ++i < argc && argv[ i ][ 0 ] != '-' ) rvas.push_back( std::strtoul( argv[ i ], nullptr, 16 ) );
			}
			else if ( !image && argv[ i ][ 0 ] != '-' ) image = argv[ i++ ];
			else
			{
				std::fprintf( stderr, "vmenter: unknown parameter %s\n", argv[ i ] );
				return 2;
			}
		}
		if ( !image )
		{
			std::fprintf( stderr, "usage: vmpfuse-vtil vmenter <image> [-vms rva...] [-json]\n" );
			return 2;
		}

		pe_view pe( pe_view::read_file( image ) );
		if ( rvas.empty() )
			for ( auto& e : discover_vm_entries( pe ) ) rvas.push_back( e.vmenter_rva );

		std::vector<vmenter_info> infos;
		for ( uint32_t rva : rvas ) infos.push_back( parse_vmenter_any( pe, rva ) );

		if ( json )
		{
			std::printf( "{\"arch\":\"%s\",\"image_base\":\"%s\",\"vmenters\":[", pe.arch(), hex( pe.image_base ).c_str() );
			for ( size_t i = 0; i < infos.size(); i++ ) std::printf( "%s%s", i ? "," : "", infos[ i ].to_json( pe ).c_str() );
			std::printf( "]}\n" );
		}
		else
		{
			for ( auto& v : infos )
			{
				std::printf( "vmenter rva %s: %s\n", hex( v.vmenter_rva ).c_str(),
							 v.ok ? ( "VMProtect " + v.family ).c_str() : ( "not parsed: " + v.error ).c_str() );
				if ( !v.vsp.empty() || !v.vip.empty() )
					std::printf( "  VSP %s, VIP %s (%s), dispatch %s, %u instructions interpreted\n", v.vsp.c_str(), v.vip.c_str(),
								 v.vip_direction > 0 ? "forward" : v.vip_direction < 0 ? "backward" : "?", v.dispatch.c_str(), v.instructions );
				if ( v.vip_entry ) std::printf( "  bytecode at %s (encrypted %s)\n", hex( *v.vip_entry ).c_str(), hex( v.vip_encrypted ).c_str() );
				if ( v.handler_table ) std::printf( "  handler table at %s\n", hex( *v.handler_table ).c_str() );
				if ( v.first_handler ) std::printf( "  first handler at %s (%s)\n", hex( *v.first_handler ).c_str(), v.first_handler_section.c_str() );
				if ( !v.context.empty() )
				{
					std::printf( "  context (VSP+off):" );
					for ( auto& s : v.context ) std::printf( " %x:%s", s.offset, s.what.c_str() );
					std::printf( "\n" );
				}
				if ( v.context_stores ) std::printf( "  %u register(s) saved by MOV [SP+off], r\n", v.context_stores );
				if ( !v.missing.empty() )
				{
					std::printf( "  not in the context:" );
					for ( auto& r : v.missing ) std::printf( " %s", r.c_str() );
					std::printf( "\n" );
				}
			}
		}
		size_t bad = std::count_if( infos.begin(), infos.end(), [ ] ( auto& v ) { return !v.ok; } );
		return infos.empty() ? 3 : bad ? 1 : 0;
	}
}
