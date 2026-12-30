// vmp-fusion `novmp`: NoVmp (Copyright (C) 2020 Can Boluk, GPL-3.0), from its main.cpp, as a subcommand.
//
//   vmpfuse-vtil novmp <image> [-vms rva...] [-sections prefix...] [-vipbase hex] [-base hex] [-noopt]
//                              [-opt:constant] [-experimental:recompile] [-out dir] [-json file] [-reduce]
//
// Changes from NoVmp's main.cpp (third_party/NoVmp/NoVmp/main.cpp, Fathom's version, not built):
//  - the VM entry discovery is the shared one (scan_cmd.cpp, same pattern), so `scan` and `novmp` agree;
//  - -out <dir>: where the .vtil routines go (default: vms\ next to the image, as NoVmp);
//  - -json <file>: a summary of every VM (status, error, statistics, files) for the vmpfuse driver;
//  - -reduce (x64): thresh's reduction passes on each optimized routine, saved as <rva>.reduced.vtil;
//  - no `pause` at the end (the driver runs it unattended);
//  - each VM entry goes through the VMENTER parser first (vmenter.cpp): a VMProtect 3.6 - 3.12 VM is not given to
//    NoVmp's lifter (3.0 - 3.5 only) but reported with "family":"3.6-3.12", which the vmpfuse driver sends to the
//    dynamic engine.
//
// This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public
// License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any
// later version.
#define _CRT_SECURE_NO_WARNINGS
#ifdef _WIN32
#include <windows.h>
#include <intrin.h>
#endif
#include <fstream>
#include <tuple>
#include <vector>
#include <algorithm>
#include <filesystem>
#include <future>
#include <linuxpe>
#include "vmprotect/image_desc.hpp"
#include "vmprotect/vtil_lifter.hpp"
#include "vmprotect/vm_state.hpp"
#include "vmprotect/native.hpp"
#if !defined( _M_IX86 )
#include "demo_compiler.hpp"
#endif
#include "pe_view.hpp"
#include "reduce.hpp"
#include "vmenter.hpp"

using namespace vtil::logger;

namespace vmpfuse
{
	static std::vector<uint8_t> read_raw( const std::string& file_path )
	{
		std::ifstream file( file_path, std::ios::binary );
		if ( !file.good() ) error( "Input file cannot be opened." );
		std::vector<uint8_t> bytes = std::vector<uint8_t>( std::istreambuf_iterator<char>( file ), {} );
		if ( bytes.size() == 0 ) error( "Input file is empty." );
		return bytes;
	}

	static void write_raw( void* data, size_t size, const std::string& file_path )
	{
		std::ofstream file( file_path, std::ios::binary );
		if ( !file.good() ) error( "File cannot be opened for write." );
		file.write( ( char* ) data, size );
	}

	struct vm_result
	{
		uint32_t rva = 0;
		bool ok = false;
		std::string error, premature, optimized, reduced;
		int64_t ins = 0, blks = 0, oins = 0, oblks = 0;
		std::string family; // from the VMENTER parser
		std::string reduce_json;
	};

	int novmp_main( int argc, const char** argv )
	{
		vtil::logger::error_hook = [ ] ( const std::string& message )
		{
			log<CON_RED>( "[*] Unexpected error: %s\n", message );
			// NOVMP_TRACE=1: the call stack, as rvas of this executable (vmpfuse-vtil*.map names them). Windows only;
			// a GNU/Linux build omits it (use a debugger or backtrace(3) there).
#ifdef _WIN32
			if ( std::getenv( "NOVMP_TRACE" ) )
			{
				void* frames[ 32 ];
				USHORT n = RtlCaptureStackBackTrace( 0, 32, frames, nullptr );
				auto base = ( uintptr_t ) GetModuleHandleW( nullptr );
				std::printf( "[stack]" );
				for ( USHORT k = 0; k < n; k++ ) std::printf( " %llx", ( unsigned long long ) ( ( uintptr_t ) frames[ k ] - base ) );
				std::printf( "\n" );
			}
#endif
			throw std::runtime_error( message );
		};
		log<CON_RED>( "NoVmp  Copyright (C) 2020 Can Boluk - no warranty, free software under the GNU GPL v3.\n" );

		if ( argc < 2 ) error( "No input file provided." );
		std::filesystem::path image_path( argv[ 1 ] );
		std::filesystem::path working_directory = vtil::make_copy( image_path ).remove_filename() / "vms";
		std::string json_path;
		bool reduce = false;

		vmp::image_desc* desc = new vmp::image_desc;
		desc->raw = read_raw( image_path.string() );
		desc->override_image_base = 0;

		// the architecture of the image must be the one of this build (VTIL's native architecture)
		{
			pe_view pv( desc->raw );
#if defined( _M_IX86 )
			if ( pv.pe64 ) error( "This is a PE32+ (x64) image: use vmpfuse-vtil.exe." );
#else
			if ( !pv.pe64 ) error( "This is a PE32 (x86) image: use vmpfuse-vtil32.exe." );
#endif
		}

		desc->has_relocs = desc->get_nt_headers()->optional_header.data_directories.basereloc_directory.present();
		desc->strip_constant_obfuscation = false;
		if ( !desc->has_relocs )
			warning( "This image has relocations stripped, NoVmp is not 100%% compatible with this switch yet." );

		bool compile = false;
		bool optimize = true;
		std::vector<uint32_t> target_vms;
		for ( int i = 2; i < argc; )
		{
			if ( !strcmp( argv[ i ], "-vms" ) )
			{
				while ( ++i < argc && argv[ i ][ 0 ] != '-' )
					target_vms.emplace_back( strtoul( argv[ i ], nullptr, 16 ) );
			}
			else if ( !strcmp( argv[ i ], "-sections" ) )
			{
				while ( ++i < argc && argv[ i ][ 0 ] != '-' )
					vmp::section_prefixes.emplace_back( argv[ i ] );
			}
			else if ( !strcmp( argv[ i ], "-vipbase" ) )
			{
				fassert( ++i < argc );
				vmp::default_vip_base = strtoull( argv[ i ], nullptr, 16 );
				i++;
			}
			else if ( !strcmp( argv[ i ], "-base" ) )
			{
				fassert( ++i < argc );
				desc->override_image_base = strtoull( argv[ i ], nullptr, 16 );
				desc->has_relocs = true;
				i++;
			}
			else if ( !strcmp( argv[ i ], "-out" ) )
			{
				fassert( ++i < argc );
				working_directory = argv[ i++ ];
			}
			else if ( !strcmp( argv[ i ], "-json" ) )
			{
				fassert( ++i < argc );
				json_path = argv[ i++ ];
			}
			else if ( !strcmp( argv[ i ], "-reduce" ) )
			{
				reduce = true;
				i++;
			}
			else if ( !strcmp( argv[ i ], "-noopt" ) )
			{
				optimize = false;
				i++;
			}
			else if ( !strcmp( argv[ i ], "-opt:constant" ) )
			{
				desc->strip_constant_obfuscation = true;
				i++;
			}
			else if ( !strcmp( argv[ i ], "-experimental:recompile" ) )
			{
				i++;
				compile = true;
			}
			else
			{
				error( "Unknown parameter: %s", argv[ i ] );
			}
		}
		std::filesystem::create_directories( working_directory );
#ifndef VMPFUSE_THRESH
		if ( reduce )
		{
			warning( "-reduce: this build has no thresh (x64 + MSVC only), ignored.\n" );
			reduce = false;
		}
#endif

		uint32_t rva_high = 0;
		uint32_t raw_low = 0;
		for ( int i = 0; i < desc->get_nt_headers()->file_header.num_sections; i++ )
		{
			win::section_header_t* scn = desc->get_nt_headers()->get_section( i );
			rva_high = std::max( scn->virtual_address + std::max( scn->virtual_size, scn->size_raw_data ), rva_high );
			raw_low = std::max( scn->ptr_raw_data, raw_low );
		}

		// VM entries: given (-vms), or discovered (shared discovery, NoVmp's pattern)
		if ( target_vms.empty() )
		{
			for ( auto& e : discover_vm_entries( pe_view( desc->raw ) ) )
			{
				desc->virt_routines.push_back( vmp::virtual_routine{ .jmp_rva = e.vmenter_rva, .mid_routine = e.mid_routine } );
				log<CON_YLW>( "Discovered vmenter at %p\n", desc->get_real_image_base() + e.site_rva );
			}
		}
		for ( uint32_t rva : target_vms )
			desc->virt_routines.push_back( vmp::virtual_routine{ .jmp_rva = rva } );

		std::vector<vm_result> results( desc->virt_routines.size() );

		const auto vm_lifter = [ & ] ( int vm_index ) -> vtil::routine*
		{
			vmp::virtual_routine* vr = &desc->virt_routines[ vm_index ];
			vm_result& res = results[ vm_index ];
			res.rva = vr->jmp_rva;
			{
				vmenter_info vi = parse_vmenter_any( pe_view( desc->raw ), vr->jmp_rva );
				res.family = vi.family;
				if ( vi.family == vm_family_table )
					throw std::runtime_error( "VMProtect 3.6 - 3.12 VM (table dispatch, handler table at " +
											  hex( vi.handler_table.value_or( 0 ) ) + "): NoVmp lifts 3.0 - 3.5; "
											  "use the dynamic engine (vmpfuse.py devirt --engine dyn)" );
			}
			log<CON_DEF>( "Lifting virtual-machine at %p...\n", vr->jmp_rva );
			vmp::vm_state state = { desc, vr->jmp_rva };
			vtil::routine* rtn = lift_il( &state );
			if ( !rtn ) return nullptr;

			res.premature = ( working_directory / vtil::format::str( "%p.premature.vtil", vr->jmp_rva ) ).string();
			vtil::save_routine( rtn, res.premature );
			res.ins = rtn->num_instructions();
			res.blks = rtn->num_blocks();
			if ( !optimize )
			{
				res.ok = true; // -noopt: the lifted routine is the result
				return rtn;
			}

			vtil::optimizer::apply_all_profiled( rtn );
			res.oins = rtn->num_instructions();
			res.oblks = rtn->num_blocks();

			{
				std::lock_guard _g{ logger_state };
				log<CON_GRN>( "\nLifted & optimized virtual-machine at %p\n", vr->jmp_rva );
				log<CON_YLW>( "Optimizer stats:\n" );
				log<CON_CYN>( " - Block count:       %-5d => %-5d (%.2f%%).\n", res.blks, res.oblks, 100.0f * float( float( res.oblks - res.blks ) / res.blks ) );
				log<CON_CYN>( " - Instruction count: %-5d => %-5d (%.2f%%).\n", res.ins, res.oins, 100.0f * float( float( res.oins - res.ins ) / res.ins ) );

				std::vector<uint8_t> bytes;
				for ( auto& [_, block] : rtn->explored_blocks )
					for ( auto& ins : *block )
						if ( ins.base->name == "vemit" )
						{
							uint8_t* bs = ( uint8_t* ) &ins.operands[ 0 ].imm().uval;
							bytes.insert( bytes.end(), bs, bs + ins.operands[ 0 ].size() );
						}
				if ( bytes.size() )
				{
					log<CON_YLW>( "Special instructions:\n" );
					size_t n = 0;
					auto dasm = vmp::disasm( bytes.data(), 0, bytes.size() );
					for ( auto& ins : dasm )
					{
						log<CON_PRP>( " - %s\n", ins );
						if ( ++n > 10 ) { log<CON_PRP>( " - ...\n" ); break; }
					}
				}
			}

			res.optimized = ( working_directory / vtil::format::str( "%p.optimized.vtil", vr->jmp_rva ) ).string();
			vtil::save_routine( rtn, res.optimized );

#ifdef VMPFUSE_THRESH
			if ( reduce )
			{
				// vmp-fusion: thresh's passes on a copy, the optimized routine stays as NoVmp made it
				auto copy = rtn->clone();
				reduce_stats st = reduce_routine( copy.get(), desc->raw );
				res.reduce_json = st.to_json();
				res.reduced = ( working_directory / vtil::format::str( "%p.reduced.vtil", vr->jmp_rva ) ).string();
				vtil::save_routine( copy.get(), res.reduced );
				log<CON_CYN>( " - thresh reduction:  %-5d => %-5d instructions.\n", st.ins_before, st.ins_after );
				copy.release(); // VTIL asserts when a routine with blocks is destroyed mid-process; the process ends soon
			}
#endif
			res.ok = true;
			return rtn;
		};

		std::vector<std::pair<size_t, std::future<vtil::routine*>>> worker_pool;
		for ( int i = 0; i < ( int ) desc->virt_routines.size(); i++ )
			worker_pool.emplace_back( i, std::async( std::launch::deferred, vm_lifter, i ) );

		for ( auto& [idx, rtn] : worker_pool )
		{
			try
			{
				desc->virt_routines[ idx ].routine = rtn.get();
			}
			catch ( const std::exception& ex )
			{
				results[ idx ].rva = desc->virt_routines[ idx ].jmp_rva;
				results[ idx ].error = ex.what();
				log<CON_RED>( "Error: %s\n", ex.what() );
			}
		}

		if ( !json_path.empty() )
		{
			std::ofstream js( json_path );
			js << "{\"engine\":\"novmp\",\"arch\":\"" << ( vmp::native_x86 ? "x86" : "x64" ) << "\",\"vms\":[";
			for ( size_t i = 0; i < results.size(); i++ )
			{
				auto& r = results[ i ];
				js << ( i ? "," : "" ) << "{\"vmenter_rva\":\"" << hex( r.rva ) << "\",\"ok\":" << ( r.ok ? "true" : "false" )
				   << ",\"family\":" << json_str( r.family );
				if ( !r.error.empty() ) js << ",\"error\":" << json_str( r.error );
				if ( !r.premature.empty() ) js << ",\"premature\":" << json_str( r.premature );
				if ( !r.optimized.empty() ) js << ",\"optimized\":" << json_str( r.optimized );
				if ( !r.reduced.empty() ) js << ",\"reduced\":" << json_str( r.reduced ) << ",\"reduce\":" << r.reduce_json;
				js << ",\"blocks\":" << r.blks << ",\"instructions\":" << r.ins << ",\"opt_blocks\":" << r.oblks
				   << ",\"opt_instructions\":" << r.oins << "}";
			}
			js << "]}\n";
		}

		size_t failed = std::count_if( results.begin(), results.end(), [ ] ( auto& r ) { return !r.ok; } );
		if ( !compile )
			return results.empty() ? 3 : ( failed == results.size() ? 1 : 0 );
#if defined( _M_IX86 )
		log<CON_RED>( "[*] -experimental:recompile is x64 only\n" );
		return 1;
#else
		uint32_t rva_sec = ( rva_high + 0xFFF ) & ~0xFFF;
		std::vector<uint8_t> byte_stream;
		for ( auto& vr : desc->virt_routines )
		{
			if ( !vr.routine ) continue;
			uint32_t rva_routine = rva_sec + byte_stream.size();
			std::vector substream = vtil::compile( vr.routine, rva_routine );
			if ( vr.jmp_rva )
			{
				uint8_t* jmp_rel32 = desc->rva_to_ptr<uint8_t>( vr.jmp_rva );
				*jmp_rel32 = 0xE9;
				*( int32_t* ) ( jmp_rel32 + 1 ) = rva_routine - ( vr.jmp_rva + 5 );
			}
			byte_stream.insert( byte_stream.end(), substream.begin(), substream.end() );
		}

		size_t scn_original_size = byte_stream.size();
		byte_stream.resize( ( scn_original_size + 0xFFF ) & ~0xFFF );
		memset( byte_stream.data() + scn_original_size, 0xCC, byte_stream.size() - scn_original_size );

		fassert( raw_low > ( sizeof( win::section_header_t ) + desc->get_nt_headers()->optional_header.size_headers ) );
		size_t img_original_size = desc->raw.size();
		desc->raw.resize( img_original_size + byte_stream.size() );
		win::image_x64_t* img = ( win::image_x64_t* ) desc->raw.data();

		win::nt_headers_x64_t* nt_hdrs = img->get_nt_headers();
		nt_hdrs->optional_header.size_code += byte_stream.size();
		nt_hdrs->optional_header.size_image += byte_stream.size();
		nt_hdrs->optional_header.size_headers += sizeof( win::section_header_t );

		win::section_header_t* scn = nt_hdrs->get_section( nt_hdrs->file_header.num_sections++ );
		memset( scn, 0, sizeof( win::section_header_t ) );
		strcpy( &scn->name.short_name[ 0 ], ".novmp" );
		scn->characteristics.cnt_code = 1;
		scn->characteristics.mem_execute = 1;
		scn->characteristics.mem_read = 1;
		scn->virtual_address = rva_sec;
		scn->ptr_raw_data = img_original_size;
		scn->size_raw_data = byte_stream.size();
		scn->virtual_size = byte_stream.size();
		memcpy( desc->raw.data() + img_original_size, byte_stream.data(), byte_stream.size() );

		image_path.replace_extension( "devirt" + image_path.extension().string() );
		write_raw( desc->raw.data(), desc->raw.size(), image_path.string() );
		log<CON_GRN>( "Recompiled image: %s\n", image_path.string() );
		return 0;
#endif
	}
}
