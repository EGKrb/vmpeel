// vmp-fusion `thresh`: thresh (godfearingman/thresh), the x64 VMProtect devirtualizer that lifts the native code of a
// function and of the VM it enters into VTIL, resolves the VM's dispatch and reduces the routine back.
//
//   vmpfuse-vtil thresh <image> (--rva <hex> | --va <hex> | --pdb <file> --fn <name>) [--size <hex>]
//                               [--out <file.vtil>] [--json <file>] [--max-iter <n>] [--verbose] [--dump]
//
// thresh's main.cpp (third_party/thresh/src/main.cpp, not built) ran one hard-coded function of its author's test
// DLL, found by name in its PDB. Here the function is given by RVA or VA (its bounds come from .pdata, else
// 0x200 bytes, the size thresh gives the handlers it discovers) or still by PDB name; the pass pipeline is the one
// of that main.cpp, with a bound on the iterations.
#ifdef _WIN32
#include <Windows.h>
#endif
#include <algorithm>
#include <cstdio>
#include <fstream>
#include <functional>
#include <string>

#include "cfg/cfg.hpp"
#include "pdb/pdb.hpp"
#include "pe/pe.hpp"
#include "vtil/to_vtil.hpp"

#include "vtil/passes/chain_sections/chain_sections.hpp"
#include "vtil/passes/collapse_stack_check/collapse_stack_check.hpp"
#include "vtil/passes/dead_stack/dead_stack.hpp"
#include "vtil/passes/fold_redundant_fork/fold_redundant_fork.hpp"
#include "vtil/passes/fold_stack_align/fold_stack_align.hpp"
#include "vtil/passes/fold_tamper_fork/fold_tamper_fork.hpp"
#include "vtil/passes/indirect_jmp/indirect_jmp.hpp"
#include "vtil/passes/mark_exits/mark_exits.hpp"
#include "vtil/passes/reg_dce/reg_dce.hpp"

#include "vtil/forward/forward.hpp"
#include "vtil/forward/report/report.hpp"

#include "spdlog/spdlog.h"

#include "pe_view.hpp"

#undef min
#undef max

namespace vmpfuse
{
	static size_t count_ins( vtil::routine* rtn )
	{
		size_t n = 0;
		for ( const auto& [v, b] : rtn->explored_blocks ) n += b->size();
		return n;
	}

	int thresh_main( int argc, const char** argv )
	{
		std::setvbuf( stdout, nullptr, _IONBF, 0 );
		if ( argc < 2 )
		{
			std::fprintf( stderr, "usage: vmpfuse-vtil thresh <image> (--rva <hex> | --va <hex> | --pdb <file> --fn <name>)\n"
								  "       [--size <hex>] [--out <file.vtil>] [--json <file>] [--max-iter <n>] [--verbose] [--dump]\n" );
			return 2;
		}
		std::string image = argv[ 1 ], pdb_path, fn_name, out, json;
		uint64_t rva = 0, va = 0, size = 0;
		int max_iter = 64;
		bool verbose = false, dump = false;
		for ( int i = 2; i < argc; i++ )
		{
			std::string a = argv[ i ];
			auto next = [ & ] () -> std::string {
				if ( i + 1 >= argc ) throw std::runtime_error( a + " needs a value" );
				return argv[ ++i ];
			};
			if ( a == "--rva" ) rva = std::stoull( next(), nullptr, 16 );
			else if ( a == "--va" ) va = std::stoull( next(), nullptr, 16 );
			else if ( a == "--size" ) size = std::stoull( next(), nullptr, 16 );
			else if ( a == "--pdb" ) pdb_path = next();
			else if ( a == "--fn" ) fn_name = next();
			else if ( a == "--out" ) out = next();
			else if ( a == "--json" ) json = next();
			else if ( a == "--max-iter" ) max_iter = std::stoi( next() );
			else if ( a == "--verbose" ) verbose = true;
			else if ( a == "--dump" ) dump = true;
			else throw std::runtime_error( "unknown option " + a );
		}
		spdlog::set_level( verbose ? spdlog::level::info : spdlog::level::warn );

		std::vector<std::uint8_t> file_bytes = pe_view::read_file( image );
		pe_view pv( file_bytes );
		if ( !pv.pe64 ) throw std::runtime_error( "thresh handles x64 (PE32+) images only" );

		pdb::pdb_fn fn{};
		if ( !pdb_path.empty() )
		{
			if ( fn_name.empty() ) throw std::runtime_error( "--pdb needs --fn <name>" );
			pdb::pdb_parser pdb( pdb_path );
			auto fns = pdb.get_fns();
			if ( !fns ) throw std::runtime_error( "PDB: " + fns.error() );
			auto fit = std::find_if( fns->begin(), fns->end(), [ & ] ( const auto& f ) { return f.fn_name.contains( fn_name ); } );
			if ( fit == fns->end() ) throw std::runtime_error( fn_name + " not found in the PDB" );
			fn = *fit;
		}
		else
		{
			if ( va ) rva = va - pv.image_base;
			if ( !rva ) throw std::runtime_error( "give --rva, --va or --pdb/--fn" );
			fn.fn_name = "fn_" + hex( rva );
			fn.fn_rva = uint32_t( rva );
			if ( auto f = pv.function_of( uint32_t( rva ) ) )
			{
				fn.fn_rva = f->first;
				fn.fn_size = f->second - f->first;
			}
			else
				fn.fn_size = 0x200;
		}
		if ( size ) fn.fn_size = uint32_t( size );
		std::fprintf( stderr, "[thresh] %s at rva %s, %s bytes\n", fn.fn_name.c_str(), hex( fn.fn_rva ).c_str(), hex( fn.fn_size ).c_str() );

		const Pe* pe = new Pe( file_bytes, "main image" );
		ZydisDecoder decoder;
		ZydisDecoderInit( &decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64 );

		cfg_fn tcfg( fn, *pe, decoder );
		if ( auto r = tcfg.build_blocks(); !r ) throw std::runtime_error( "CFG: " + r.error() );
		auto* trtn = vtil::to_vtil( tcfg );
		std::unordered_set<vtil::vip_t> cleaned;
		std::unordered_set<std::uint32_t> exit_vips;

		vtil::optimizer::apply_all( trtn );

		int iter = 0;
		bool converged = true;
		pe_aware_tracer tr{ *pe };
		vtil::forward::states fs;
		fs.entries.insert( trtn->entry_point );

		vtil::passes::fold_stack_align( trtn, tr, fs, *pe );
		trtn->entry_point->insert( trtn->entry_point->begin(),
								   vtil::instruction{ &vtil::ins::band, { vtil::REG_FLAGS, vtil::operand{ ~0x100ull, 64 } } } );
		while ( true )
		{
			while ( true )
			{
				if ( iter >= max_iter )
				{
					std::fprintf( stderr, "[thresh] stopped after %d iterations (--max-iter)\n", iter );
					converged = false;
					break;
				}
				std::vector<vtil::basic_block*> fresh;
				for ( auto& [v, b] : trtn->explored_blocks )
					if ( cleaned.insert( v ).second ) fresh.push_back( b.get() );
				vtil::transform_parallel( fresh, [ ] ( vtil::basic_block* blk ) {
					vtil::optimizer::stack_pinning_pass{}.pass( blk, false );
					vtil::optimizer::istack_ref_substitution_pass{}.pass( blk, false );
					vtil::optimizer::stack_propagation_pass{}.pass( blk, false );
					vtil::optimizer::mov_propagation_pass{}.pass( blk, false );
					vtil::optimizer::dead_code_elimination_pass{}.pass( blk, false );
				} );
				for ( auto* b : fresh ) tr.flush( b );

				std::vector<vtil::basic_block*> ordered;
				std::unordered_set<vtil::basic_block*> pending( fresh.begin(), fresh.end() );
				for ( auto* b : fs.dirty ) pending.insert( const_cast< vtil::basic_block* >( b ) );
				std::function<void( vtil::basic_block* )> visit = [ & ] ( vtil::basic_block* b ) {
					if ( !pending.erase( b ) ) return;
					for ( auto* p : b->prev ) visit( p );
					ordered.push_back( b );
				};
				for ( auto* b : fresh ) visit( b );
				for ( auto* b : fs.dirty ) visit( const_cast< vtil::basic_block* >( b ) );
				fs.dirty.clear();

				vtil::passes::fold_stack_align( trtn, tr, fs, *pe );
				std::size_t folded = vtil::forward::run( ordered, fs, *pe );
				for ( auto* b : ordered ) tr.flush( b );

				auto resolved = vtil::passes::resolve_indirects( trtn, tcfg, *pe, tr, exit_vips, fs );
				vtil::passes::collapse_stack_checks( trtn, tcfg, tr, fs );
				++iter;
				std::fprintf( stderr, "[thresh] iteration %d: %zu blocks\n", iter, trtn->explored_blocks.size() );
				if ( !resolved && !folded && fs.dirty.empty() ) break;
			}
			tr.flush();
			if ( !converged || !vtil::passes::chain_sections( trtn, tcfg, *pe, tr, fs ) ) break;
		}

		vtil::forward::fold_loads( trtn, fs, *pe );
		vtil::passes::reg_dce( trtn );
		if ( verbose ) vtil::forward::report( trtn, fs, *pe );
		vtil::passes::mark_exits( trtn );

		std::size_t native = 0;
		for ( const auto& [r, b] : tcfg.get_blocks() ) native += b.instrs.size();
		std::size_t lifted = count_ins( trtn );

		vtil::optimizer::apply_all_profiled( trtn );
		vtil::passes::fold_tamper_forks( trtn, tr, *pe );
		vtil::passes::dead_stack_removal( trtn, tr );
		vtil::passes::fold_redundant_forks( trtn, tr );
		std::size_t final_ins = count_ins( trtn );

		std::fprintf( stderr, "[thresh] %zu native instructions -> %zu IL lifted -> %zu IL final, %zu blocks\n", native, lifted,
					  final_ins, trtn->explored_blocks.size() );
		if ( !out.empty() ) vtil::save_routine( trtn, out );
		if ( dump || out.empty() ) vtil::debug::dump( trtn );
		if ( verbose ) vtil::print_unhandled();

		if ( !json.empty() )
		{
			std::ofstream js( json );
			js << "{\"engine\":\"thresh\",\"function\":" << json_str( fn.fn_name ) << ",\"function_rva\":\"" << hex( fn.fn_rva )
			   << "\",\"function_size\":\"" << hex( fn.fn_size ) << "\",\"iterations\":" << iter
			   << ",\"converged\":" << ( converged ? "true" : "false" ) << ",\"native_instructions\":" << native
			   << ",\"lifted_instructions\":" << lifted << ",\"final_instructions\":" << final_ins
			   << ",\"blocks\":" << trtn->explored_blocks.size();
			if ( !out.empty() ) js << ",\"routine\":" << json_str( out );
			js << "}\n";
		}
		return converged ? 0 : 4;
	}
}
