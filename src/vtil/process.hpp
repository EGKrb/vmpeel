// vmp-fusion: helpers to find and start the external engines (vmpfuse-mog.exe, the Python side for `peel`).
#pragma once

#include <cstdlib>
#include <filesystem>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
// POSIX port: the same API, implemented with fork/exec and the std::filesystem conversions.
#include <unistd.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <csignal>
#include <ctime>
#include <cerrno>
using DWORD = unsigned int;
#endif

#ifndef VMPFUSE_SOURCE_DIR
#define VMPFUSE_SOURCE_DIR ""
#endif

namespace vmpfuse::proc
{
	namespace fs = std::filesystem;

	inline std::wstring widen( const std::string& s )
	{
		if ( s.empty() ) return {};
#ifdef _WIN32
		int n = MultiByteToWideChar( CP_ACP, 0, s.data(), ( int ) s.size(), nullptr, 0 );
		std::wstring w( n, L'\0' );
		MultiByteToWideChar( CP_ACP, 0, s.data(), ( int ) s.size(), w.data(), n );
		return w;
#else
		// std::filesystem::path carries the native-encoding conversion (UTF-8 locale on Linux).
		return fs::path( s ).wstring();
#endif
	}

#ifndef _WIN32
	// The narrow (native) form of a wide string, for the exec* family and the environment.
	inline std::string narrow( const std::wstring& w )
	{
		return fs::path( w ).string();
	}
#endif

	inline bool is_file( const fs::path& p )
	{
		std::error_code ec;
		return !p.empty() && fs::is_regular_file( p, ec );
	}

	// The directory of the running executable (dist\ or build\).
	inline fs::path self_dir()
	{
#ifdef _WIN32
		std::wstring buf( MAX_PATH, L'\0' );
		for ( ;; )
		{
			DWORD n = GetModuleFileNameW( nullptr, buf.data(), ( DWORD ) buf.size() );
			if ( n == 0 ) return {};
			if ( n < buf.size() ) { buf.resize( n ); break; }
			buf.resize( buf.size() * 2 );
		}
		return fs::path( buf ).parent_path();
#else
		std::error_code ec;
		fs::path exe = fs::read_symlink( "/proc/self/exe", ec );
		if ( ec ) return {};
		return exe.parent_path();
#endif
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
#ifdef _WIN32
		wchar_t found[ MAX_PATH ];
		if ( SearchPathW( nullptr, exe_name, nullptr, MAX_PATH, found, nullptr ) )
		{
			how = "PATH";
			return fs::path( found );
		}
#else
		// Scan $PATH for the executable, dropping any Windows ".exe" suffix of the name.
		fs::path want( fs::path( std::wstring( exe_name ) ).string() );
		if ( want.extension() == ".exe" ) want.replace_extension();
		if ( const char* path = std::getenv( "PATH" ); path && *path )
		{
			std::string ps( path );
			size_t start = 0;
			while ( start <= ps.size() )
			{
				size_t sep = ps.find( ':', start );
				std::string dir = ps.substr( start, sep == std::string::npos ? std::string::npos : sep - start );
				if ( !dir.empty() )
				{
					fs::path cand = fs::path( dir ) / want;
					if ( is_file( cand ) ) { how = "PATH"; return cand; }
				}
				if ( sep == std::string::npos ) break;
				start = sep + 1;
			}
		}
#endif
		how = "searched " + searched + ", PATH";
		return {};
	}

	// One argument quoted the way CommandLineToArgvW / the MSVC runtime read it back (used only on Windows, where a
	// command line is a single string; on POSIX each argument is passed to exec* as its own element, unquoted).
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
		DWORD error = 0; // GetLastError() / errno when it could not start
	};

	// Runs exe with args and waits. With log_file, stdout and stderr go to that file (created or truncated);
	// otherwise the child shares this console. timeout_ms = 0 waits forever; on a timeout the child is killed.
	// cwd: the child's working directory (empty: this one).
	inline run_result run( const fs::path& exe, const std::vector<std::wstring>& args, const fs::path& log_file = {},
						   DWORD timeout_ms = 0, const fs::path& cwd = {} )
	{
		run_result r;
#ifdef _WIN32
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
#else
		// Build the argv array (exe first), narrow for exec*.
		std::vector<std::string> store;
		store.reserve( args.size() + 1 );
		store.push_back( exe.string() );
		for ( auto& a : args ) store.push_back( narrow( a ) );
		std::vector<char*> argv;
		argv.reserve( store.size() + 1 );
		for ( auto& s : store ) argv.push_back( const_cast<char*>( s.c_str() ) );
		argv.push_back( nullptr );

		std::string clog = log_file.string();
		std::string ccwd = cwd.string();

		pid_t pid = fork();
		if ( pid < 0 )
		{
			r.error = ( DWORD ) errno;
			return r;
		}
		if ( pid == 0 )
		{
			// child
			if ( !ccwd.empty() && chdir( ccwd.c_str() ) != 0 ) _exit( 127 );
			if ( !clog.empty() )
			{
				int fd = open( clog.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644 );
				if ( fd < 0 ) _exit( 127 );
				dup2( fd, STDOUT_FILENO );
				dup2( fd, STDERR_FILENO );
				if ( fd > STDERR_FILENO ) close( fd );
			}
			execv( store[ 0 ].c_str(), argv.data() );
			_exit( 127 ); // exec failed
		}
		// parent
		r.started = true;
		int status = 0;
		if ( timeout_ms == 0 )
		{
			while ( waitpid( pid, &status, 0 ) < 0 && errno == EINTR ) {}
		}
		else
		{
			// Poll until the deadline, then SIGKILL on a timeout.
			const DWORD step_ms = 10;
			DWORD waited = 0;
			for ( ;; )
			{
				pid_t w = waitpid( pid, &status, WNOHANG );
				if ( w == pid ) break;
				if ( w < 0 && errno != EINTR ) break;
				if ( waited >= timeout_ms )
				{
					r.timed_out = true;
					kill( pid, SIGKILL );
					while ( waitpid( pid, &status, 0 ) < 0 && errno == EINTR ) {}
					break;
				}
				timespec ts { 0, ( long ) step_ms * 1000000L };
				nanosleep( &ts, nullptr );
				waited += step_ms;
			}
		}
		if ( r.timed_out )
			r.code = 1;
		else if ( WIFEXITED( status ) )
			r.code = ( DWORD ) WEXITSTATUS( status );
		else
			r.code = 1;
		return r;
#endif
	}
}
