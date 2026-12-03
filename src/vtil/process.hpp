// vmp-fusion: helpers to find and start the external engines (vmpfuse-mog.exe, the Python side for `peel`).
#pragma once
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <cstdlib>
#include <filesystem>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#ifndef VMPFUSE_SOURCE_DIR
#define VMPFUSE_SOURCE_DIR ""
#endif

namespace vmpfuse::proc
{
	namespace fs = std::filesystem;

	inline std::wstring widen( const std::string& s )
	{
		if ( s.empty() ) return {};
		int n = MultiByteToWideChar( CP_ACP, 0, s.data(), ( int ) s.size(), nullptr, 0 );
		std::wstring w( n, L'\0' );
		MultiByteToWideChar( CP_ACP, 0, s.data(), ( int ) s.size(), w.data(), n );
		return w;
	}

	inline bool is_file( const fs::path& p )
	{
		std::error_code ec;
		return !p.empty() && fs::is_regular_file( p, ec );
	}

	// The directory of the running executable (dist\ or build\).
	inline fs::path self_dir()
	{
		std::wstring buf( MAX_PATH, L'\0' );
		for ( ;; )
		{
			DWORD n = GetModuleFileNameW( nullptr, buf.data(), ( DWORD ) buf.size() );
			if ( n == 0 ) return {};
			if ( n < buf.size() ) { buf.resize( n ); break; }
			buf.resize( buf.size() * 2 );
		}
		return fs::path( buf ).parent_path();
	}

	// Looks an external executable up: the explicit path, then the environment variable, then the candidates
	// (in order), then the PATH. `how` says which one matched, or what was searched.
	inline std::optional<fs::path> find_tool( const std::string& explicit_path, const char* explicit_flag,
											  const char* env_var, const std::vector<std::pair<fs::path, const char*>>& candidates,
											  const wchar_t* exe_name, std::string& how )
	{
		if ( !explicit_path.empty() )
		{
			how = explicit_flag;
			if ( is_file( explicit_path ) ) return fs::path( explicit_path );
			return {};
		}
		if ( const char* env = std::getenv( env_var ); env && *env )
		{
			how = env_var;
			if ( is_file( env ) ) return fs::path( env );
			return {};
		}
		std::string searched = env_var;
		for ( auto& [p, label] : candidates )
		{
			if ( is_file( p ) ) { how = label; return p; }
			searched += std::string( ", " ) + label;
		}
		wchar_t found[ MAX_PATH ];
		if ( SearchPathW( nullptr, exe_name, nullptr, MAX_PATH, found, nullptr ) )
		{
			how = "PATH";
			return fs::path( found );
		}
		how = "searched " + searched + ", PATH";
		return {};
	}

	// One argument quoted the way CommandLineToArgvW / the MSVC runtime read it back.
	inline void append_quoted( std::wstring& cmd, const std::wstring& arg )
	{
		if ( !cmd.empty() ) cmd += L' ';
		if ( !arg.empty() && arg.find_first_of( L" \t\n\v\"" ) == std::wstring::npos )
		{
			cmd += arg;
			return;
		}
		cmd += L'"';
		for ( size_t i = 0;; i++ )
		{
			size_t backslashes = 0;
			while ( i < arg.size() && arg[ i ] == L'\\' ) { i++; backslashes++; }
			if ( i == arg.size() )
			{
				cmd.append( backslashes * 2, L'\\' );
				break;
			}
			if ( arg[ i ] == L'"' )
			{
				cmd.append( backslashes * 2 + 1, L'\\' );
				cmd += L'"';
			}
			else
			{
				cmd.append( backslashes, L'\\' );
				cmd += arg[ i ];
			}
		}
		cmd += L'"';
	}

	struct run_result
	{
		bool started = false;
		bool timed_out = false;
		DWORD code = 1;
		DWORD error = 0; // GetLastError() when it could not start
	};

	// Runs exe with args and waits. With log_file, stdout and stderr go to that file (created or truncated);
	// otherwise the child shares this console. timeout_ms = 0 waits forever; on a timeout the child is killed.
	// cwd: the child's working directory (empty: this one).
	inline run_result run( const fs::path& exe, const std::vector<std::wstring>& args, const fs::path& log_file = {},
						   DWORD timeout_ms = 0, const fs::path& cwd = {} )
	{
		run_result r;
		std::wstring cmd;
		append_quoted( cmd, exe.wstring() );
		for ( auto& a : args ) append_quoted( cmd, a );

		STARTUPINFOW si = { sizeof( si ) };
		HANDLE log = INVALID_HANDLE_VALUE;
		BOOL inherit = FALSE;
		if ( !log_file.empty() )
		{
			SECURITY_ATTRIBUTES sa = { sizeof( sa ), nullptr, TRUE };
			log = CreateFileW( log_file.wstring().c_str(), GENERIC_WRITE, FILE_SHARE_READ, &sa, CREATE_ALWAYS,
							   FILE_ATTRIBUTE_NORMAL, nullptr );
			if ( log == INVALID_HANDLE_VALUE )
			{
				r.error = GetLastError();
				return r;
			}
			si.dwFlags = STARTF_USESTDHANDLES;
			si.hStdInput = GetStdHandle( STD_INPUT_HANDLE );
			si.hStdOutput = log;
			si.hStdError = log;
			inherit = TRUE;
		}

		PROCESS_INFORMATION pi = {};
		std::wstring wcwd = cwd.wstring();
		if ( !CreateProcessW( exe.wstring().c_str(), cmd.data(), nullptr, nullptr, inherit, 0, nullptr,
							  wcwd.empty() ? nullptr : wcwd.c_str(), &si, &pi ) )
		{
			r.error = GetLastError();
			if ( log != INVALID_HANDLE_VALUE ) CloseHandle( log );
			return r;
		}
		r.started = true;
		if ( WaitForSingleObject( pi.hProcess, timeout_ms ? timeout_ms : INFINITE ) == WAIT_TIMEOUT )
		{
			r.timed_out = true;
			TerminateProcess( pi.hProcess, 1 );
			WaitForSingleObject( pi.hProcess, INFINITE );
		}
		GetExitCodeProcess( pi.hProcess, &r.code );
		CloseHandle( pi.hThread );
		CloseHandle( pi.hProcess );
		if ( log != INVALID_HANDLE_VALUE ) CloseHandle( log );
		return r;
	}
}
