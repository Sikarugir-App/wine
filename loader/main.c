/*
 * Emulator initialisation code
 *
 * Copyright 2000 Alexandre Julliard
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public
 * License along with this library; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

#include "config.h"

#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dlfcn.h>
#include <limits.h>
#ifdef HAVE_SYS_SYSCTL_H
# include <sys/sysctl.h>
#endif
#ifdef __APPLE__
# include <crt_externs.h>
# include <dlfcn.h>
# include <mach-o/dyld.h>
# include <mach-o/getsect.h>
#endif

#include "main.h"

#if defined(__APPLE__) && !defined(HAVE_WINE_PRELOADER)

/* Not using the preloader (ARM64, or x86_64 with Xcode 15.3+):
 * On x86_64, PAGEZERO is one 4K page and then a zero-fill WINE_RESERVE
 * section is used to reserve the low 8GB of address space.
 *
 * On ARM64, PAGEZERO is used to reserve the low 8GB of address space.
 */
#ifdef __x86_64__
__asm__(".zerofill WINE_RESERVE,WINE_RESERVE");
static char __wine_reserve[0x1fffff000] __attribute__((section("WINE_RESERVE, WINE_RESERVE")));
#endif

static struct wine_preload_info preload_info[] =
{
#ifdef __x86_64__
    { __wine_reserve,  sizeof(__wine_reserve)  }, /*         0x1000 -    0x200000000: low 8GB */
#else
    { (void *)0x1000, 0 },                        /*         0x1000 - end of PAGEZERO */
#endif
    { 0, 0 }                                      /* end of list */
};

__attribute((visibility("default"))) struct wine_preload_info *wine_main_preload_info = preload_info;

static void init_reserved_areas(void)
{
    int i;

#ifndef __x86_64__
    Dl_info dli;
    /* Fill in the size of PAGEZERO */
    if (dladdr( __func__, &dli ))
    {
        unsigned long size = 0;
        getsegmentdata( dli.dli_fbase, "__PAGEZERO", &size );
        if (size)
            wine_main_preload_info[0].size = size - (intptr_t)wine_main_preload_info[0].addr;
    }
#endif

    for (i = 0; wine_main_preload_info[i].size != 0; i++)
    {
        /* Match how the preloader maps reserved areas: */
        mmap(wine_main_preload_info[i].addr, wine_main_preload_info[i].size, PROT_NONE,
             MAP_FIXED | MAP_NORESERVE | MAP_PRIVATE | MAP_ANON, -1, 0);
    }
}

#elif defined(__APPLE__) && defined(__x86_64__)

#include <mach/mach.h>
#include <mach/mach_vm.h>

/* the preloader will set this variable */
const __attribute((visibility("default"))) struct wine_preload_info *wine_main_preload_info = NULL;

/* Loader started without the preloader (missing, or a build with neither the preloader
 * nor the WINE_RESERVE section): the low 8GB would be left to the system frameworks and
 * every fixed-address PE image and 32-bit allocation would fail later.  Reserve what is
 * still free in that range now and report it the way the preloader does, so ntdll can
 * still place 32-bit code there.  Frameworks that already own pages in the range keep
 * them; only the holes are mapped. */
static struct wine_preload_info fallback_preload_info[64];

static void init_reserved_areas(void)
{
    static const mach_vm_address_t low = 0x1000, high = 0x200000000;
    mach_vm_address_t addr = low;
    unsigned int count = 0;

    if (wine_main_preload_info) return;

    while (addr < high && count < sizeof(fallback_preload_info) / sizeof(fallback_preload_info[0]) - 1)
    {
        vm_region_basic_info_data_64_t info;
        mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
        mach_port_t object = MACH_PORT_NULL;
        mach_vm_address_t region = addr, hole_end;
        mach_vm_size_t size = 0;
        kern_return_t kr;

        kr = mach_vm_region( mach_task_self(), &region, &size, VM_REGION_BASIC_INFO_64,
                             (vm_region_info_t)&info, &info_count, &object );
        if (object != MACH_PORT_NULL) mach_port_deallocate( mach_task_self(), object );
        hole_end = (kr == KERN_SUCCESS && region < high) ? region : high;

        if (hole_end > addr &&
            mmap( (void *)addr, hole_end - addr, PROT_NONE,
                  MAP_FIXED | MAP_NORESERVE | MAP_PRIVATE | MAP_ANON, -1, 0 ) == (void *)addr)
        {
            fallback_preload_info[count].addr = (void *)addr;
            fallback_preload_info[count].size = hole_end - addr;
            count++;
        }
        if (kr != KERN_SUCCESS) break;
        addr = region + size;
    }

    if (count)
    {
        fprintf( stderr, "wine: preloader not used, reserved %u free ranges below 8GB at run time\n", count );
        wine_main_preload_info = fallback_preload_info;
    }
}

#else

/* the preloader will set this variable */
const __attribute((visibility("default"))) struct wine_preload_info *wine_main_preload_info = NULL;

static void init_reserved_areas(void)
{
}

#endif

/* canonicalize path and return its directory name */
static char *realpath_dirname( const char *name )
{
    char *p, *fullpath = realpath( name, NULL );

    if (fullpath)
    {
        p = strrchr( fullpath, '/' );
        if (p == fullpath) p++;
        if (p) *p = 0;
    }
    return fullpath;
}

/* if string ends with tail, remove it */
static char *remove_tail( const char *str, const char *tail )
{
    size_t len = strlen( str );
    size_t tail_len = strlen( tail );
    char *ret;

    if (len < tail_len) return NULL;
    if (strcmp( str + len - tail_len, tail )) return NULL;
    ret = malloc( len - tail_len + 1 );
    memcpy( ret, str, len - tail_len );
    ret[len - tail_len] = 0;
    return ret;
}

/* build a path from the specified dir and name */
static char *build_path( const char *dir, const char *name )
{
    size_t len = strlen( dir );
    char *ret = malloc( len + strlen( name ) + 2 );

    memcpy( ret, dir, len );
    if (len && ret[len - 1] != '/') ret[len++] = '/';
    strcpy( ret + len, name );
    return ret;
}

static const char *get_self_exe(void)
{
#if defined(__linux__) || defined(__FreeBSD_kernel__) || defined(__NetBSD__)
    return "/proc/self/exe";
#elif defined (__FreeBSD__) || defined(__DragonFly__)
    static int pathname[] = { CTL_KERN, KERN_PROC, KERN_PROC_PATHNAME, -1 };
    size_t path_size = PATH_MAX;
    char *path = malloc( path_size );
    if (path && !sysctl( pathname, sizeof(pathname)/sizeof(pathname[0]), path, &path_size, NULL, 0 ))
        return path;
    free( path );
#elif defined(__APPLE__)
    uint32_t path_size = PATH_MAX;
    char *path = malloc( path_size );
    if (path && !_NSGetExecutablePath( path, &path_size ))
        return path;
    free( path );
#endif
    return NULL;
}

static void *try_dlopen( const char *argv0 )
{
    char *dir, *path, *p;
    void *handle;

    if (!argv0) return NULL;
    if (!(dir = realpath_dirname( argv0 ))) return NULL;

    if ((p = remove_tail( dir, "/loader" )))
        path = build_path( p, "dlls/ntdll/ntdll.so" );
#if defined(__APPLE__) && defined(__aarch64__)
    else if ((p = remove_tail( dir, "/wine.app/Contents/MacOS" )))
        path = build_path( p, "ntdll.so" );
#endif
    else
        path = build_path( dir, "ntdll.so" );

    handle = dlopen( path, RTLD_NOW | RTLD_NODELETE );
    free( p );
    free( dir );
    free( path );
    return handle;
}


/**********************************************************************
 *           main
 */
int main( int argc, char *argv[] )
{
    void *handle;

    init_reserved_areas();

    if ((handle = try_dlopen( get_self_exe() )) ||
        (handle = try_dlopen( argv[0] )))
    {
        void (*init_func)(int, char **) = dlsym( handle, "__wine_main" );
        if (init_func) init_func( argc, argv );
        fprintf( stderr, "wine: __wine_main function not found in ntdll.so\n" );
        exit(1);
    }

    fprintf( stderr, "wine: could not load ntdll.so: %s\n", dlerror() );
    pthread_detach( pthread_self() );  /* force importing libpthread for OpenGL */
    exit(1);
}
