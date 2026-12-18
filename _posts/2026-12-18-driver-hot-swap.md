---
title: "Windows Internals: Look, Ma, No Reboots! — Inside Driver Hot-Swap"
date: 2026-12-18
tags: [posts]
excerpt: "Examining the Driver Hot-Swap feature on Windows"
---
Introduction
---
A few months ago I was involved in a conversation with some friends related to some kernel-mode features on Windows. The conversation was specifically related to Windows support for things like [Hypervisor Hot Restart](https://techcommunity.microsoft.com/blog/windowsosplatform/azure-host-os-update-with-hypervisor-hot-restart/3918850) to allow the ability to load a new version of software (even in kernel-mode) without requiring the ability to reboot. Of course, during the conversation, my friend [Alex Ionescu](https://x.com/aionescu) had something valuable to add! What he mentioned was that "there is something called _DriverProxy_ that seems interesting - go look into it". I immediately went to work on investigating DriverProxy back in my hotel room, but much to my disappointment I quickly realized that although DriverProxy was _present_ on Windows - it was not wired up (and is the case at the time of this blog post). I also came to find out the actual name of "DriverProxy" is "Driver Hot-Swap" and that DriverProxy is a component of **Driver Hot-Swap**.

Although I was slightly discouraged, I gained more hope because of the fact that I always try to keep up with the latest [Windows Insider Preview](https://blogs.windows.com/windows-insider/) builds and I noticed that in the months since Alex mentioned this feature to me that more code had been showing up related to Driver Hot-Swap (but still not wired up). After some more investigation related to items in the public domain, it seems (unfortunately) that at this time Driver Hot-Swap is only actually used for [Azure Host OS](https://techcommunity.microsoft.com/blog/windowsosplatform/azure-host-os-%E2%80%93-cloud-host/3709528). This makes a ton of sense - as this is a perfect feature to facilitate updating drivers in Azure without requiring a reboot!

The current indication that Driver Hot-Swap is currently "Azure-Host-OS-only" comes from a [talk](https://youtu.be/Y-3KWd7ld0E?si=VQGYrKHJWOaxVQWU&t=678) I found that [Mark Russinovich](https://markrussinovich.com/) delivered at Microsoft Build 2025 on the latest innovations in Azure. While discussing "Azure host upgrade" features, he briefly mentioned "driver hot swap" (which is another term for Driver Hot-Swap). This, coupled with the fact that the feature is _not_ wired-up in any edition of Windows (including Windows Server Azure Edition) leads me to believe that we are currently in an "Azure-Host-OS-only" holding pattern, with the hope that it eventually makes its way to Windows client editions.

Aside from the Driver Hot-Swap patent and a few MSDN pages on PE image headers referencing "Driver Hot-Swap," Mark's talk is one of the only public mentions of this feature to date (at least to my knowledge — and please feel free to correct me if I'm wrong!). As you can see from my blog posts, I really enjoy both exploitation and reverse engineering - but I really love investigating brand new or underexplored areas of the Windows ecosystem. Given this, I wanted to do a blog post on how Driver Hot-Swap works under the hood. We will investigate in this post Driver Hot-Swap V2 (yes! Even though you may not have even heard of Driver Hot-Swap before we are already on V2!), the undocumented compiler/linker flags, how the Secure Kernel is used to facilitate Driver Hot-Swap, and show why this is a very interesting feature and something that is very useful!

> Before we move on to the analysis, the reader should be aware that (as mentioned) this analysis was performed on a Windows Insider Preview build which it is only possible to perform static analysis because the feature is not wired-up on Windows. Based on the fact that [hot patching](https://techcommunity.microsoft.com/blog/windowsosplatform/hotpatching-on-windows/2959541), which was first introduced only for Azure, is now available for Windows client devices as of 24H2 the assumption is that (hopefully) we see Driver Hot-Swap actually used on future Windows builds. Additionally, if Driver Hot-Swap ever becomes available in Windows itself some of this post could become irrelevant or outright incorrect. I will take care to either update this post or make a "redux" post with the updates.

What Is Driver Hot-Swap?
---
Think about being a kernel developer for a second and you have either a critical update in a part of your driver or you want to ship updates fast. This becomes difficult because kernel-code requires precision. Beyond all of the testing required for shipping kernel-code it requires end-users typically to reboot their machines and perform other types of maintenance. [Hot Patch](https://techcommunity.microsoft.com/blog/windowsosplatform/hotpatching-on-windows/2959541) is a perfect candidate for such an issue! You have a flaw in a function in your driver, and you want users to use an updated version. However, Hot Patch actually requires _two instances_ of the driver to be present in memory (although technically the "hot-patch" image, which contains the hot-patch, is not the _entire_ image itself). From the Microsoft Hot Patch blog:

> Patch images... are standard PE (Portable Executable) images, but they contain special information...

Additionally:

> Each patch image is designed for a specific base image... Once the hotpatch image is mapped, the patch engine... [patches] all callees of patched functions in the patch image to jump to the corresponding functions in the base image. The reason for this is to ensure that all the unpatched code executes from the original base image. For example, if function A calls function B in the original base image and the patch image patches function A but not function B, then the patch engine will update function B in the patch image to jump to function B in the original base image...

So, as we can see, Hot Patch is great - but it requires multiple images in-memory. Maintaining multiple images in-memory becomes a requirement quickly when you start to consider various scenarios like the ability to allow Windows to, for backwards compatibility, provide the ability to revert to the original image if something goes wrong. This involves a ton of complexity, and even (previously) Microsoft researchers have [previously found vulnerabilities](https://i.blackhat.com/USA-20/Thursday/us-20-Amar-Breaking-VSM-By-Attacking-SecureKernal.pdf) due to this complexity (like undoing hot patches).

The main point of contention here is that Hot Patch is not really designed to _replace_ drivers - it is to make (hopefully smaller) changes to a given driver, such as patching code or replacing a function. But in order to do this we require two executing drivers in-memory for the same image (although, as mentioned, optimizations are in place).

What if we - instead of hot-_patching_ a driver - hot-_swapped_ the driver itself? Sure, there are still issues to be worked-out (like external calls to the driver, fixing up global data references, timing the swap itself, additional developer friction to use the feature, etc.) but this avoids a lot of this complexity (while also recognizing that Driver Hot-Swap has to work in-tandem with hot-patching as we will see shortly). This would be a very cool feature - and it is one that Microsoft has already thought about! Enter Driver Hot-Swap!

Driver Hot-Swap is a feature that allows hot-swapping drivers transparently to developers and not requiring a system reboot. The [Driver Hot-Swap patent](https://patents.justia.com/patent/12547556) gives an overview of the feature, but we will use a combination of the reverse engineering/static analysis and the patent to give an overview of the feature.

Driver Hot-Swap works using the concept of _DriverProxy Endpoints_. DriverProxy Endpoints are effectively any exported function (with both C and C++ linkage supported) in a driver that may potentially be called by other drivers (including functions like `DriverUnload`, etc. that may also be called by the OS itself). A driver which intends to use Driver Hot-Swap (and, thus, contains DriverProxy Endpoints) must also compile into [Kernel Control Flow Guard](https://i.blackhat.com/BH-USA-25/Presentations/USA-25-McGarr-Out-Of-Control-KCFG-And-KCET.pdf) support. DriverProxy Endpoints are what allow Driver Hot-Swap to perform its work - which is the ability to literally hot-swap drivers. A developer is able to swap from `Driver_v1.sys` to `Driver_v2.sys` without any reboot or without any friction to developers. Driver Hot-Swap uses the DriverProxy Endpoints in order to track external calls to the Driver Hot-Swap-enabled driver (remember DriverProxy Endpoints are exports, so any driver (or even the OS) could be invoking these exports). This tracking is what allows the Driver Hot-Swap infrastructure to select the best "time" to swap out "driver 1" for "driver 2" (the driver to hot-swap). Once Driver Hot-Swap is able to determine the target endpoints developers are expected to use the Driver Hot-Swap wrapper functions to call into the driver - which allows Driver Hot-Swap to manage calls and choose when to hot-swap the driver.

However, there are more things that an external driver may need to access. Think about, for instance, the fact that a driver may define a global variable for usage by the driver. If there are two instances of a driver present, that global data is now defined twice in memory. Worse, however, is that the global data is now referenced by _two addresses_ in memory. If a driver is hot-swapped, there could still be lingering accesses to global data in the `.data` section, for example, which now no longer exist or have moved. This is where Hot Patch is relevant to Driver Hot-Swap.

> Please note that this post will go over _some_ Hot Patch internals, but it is not a Hot Patch internals post!

Hot Patch is there to allow a _second_ loaded image (the image to be used in the hot-swap) for Driver Hot-Swap, where data-access to the new hot-swapped driver ("driver 2") corresponds back to the original driver (driver 1). Hot Patching is then used to fix-up any references to said global data so that data accesses can work seamlessly. We will see later exactly how this works, with help from the compiler and Hot Patch!

Now the reader may be confused - "I thought you just told me that we don't need two drivers in-memory for Driver Hot-Swap? Now you are telling me we do?". Yes, Driver Hot-Swap (as we will see) still leverages Hot Patch to perform patching, but it is only a _special_ patching which, although a second driver instance is required, **ONLY THE HOT-SWAPPED DRIVER WILL OWN LIVE EXECUTION, WITH THE PREVIOUS DRIVER ONLY BEING NEEDED TO REDIRECT DATA ACCESS** - which _greatly_ reduces complexity.

> Note that going forward in this blog, DriverProxy and Driver Hot-Swap become interchangeably used. This is because all of the [Secure Calls](https://connormcgarr.github.io/secure-calls-and-skbridge/) are labeled as "DriverProxy", the documented functions for use by Microsoft, etc.

We have heard about Driver Hot-Swap and DriverProxy Endpoints but not yet the "magic" that makes up the feature. Driver Hot-Swap can be broken down into multiple components:

1. DriverProxy
   1. DriverProxy "Layer" (not an official term)
      - Represents all of the encapsulated code that makes up DriverProxy (including DriverProxy extensions, DriverProxy Endpoints, etc.)
   2. DriverProxy _Extension_
      - A type of "object" (not an "object manager object") which maintains DriverProxy state, contains synchronization primitives, etc.
   {: type="a"}
2. DriverProxy Endpoints (we have already talked about this)
3. Hot Patching (though it is used in other places and isn't mutually exclusive with Driver Hot-Swap)

Referring back to the patent, we can see several diagrams which outline each of these components (with the exception being "DriverProxy Layer" because it refers to just the overall code we will see later).

- DriverProxy Extension

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-1.png" alt="">

- DriverProxy Endpoint

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-2.png" alt="">

- Overall Driver Hot-Swap Architecture/Flow (including Hot Patching)

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-3.png" alt="">

The last image above will be the subject of this blog post. We will start with locating and using the undocumented compiler/linker flags used to opt-in to Driver Hot-Swap and follow execution (as best as we can without dynamic analysis) through driver load to hot swapping a driver.

Compiling with Driver Hot-Swap Support
---

Searching around for "DriverProxy" or "Driver Hot-Swap" on [Microsoft documentation](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iogetdriverproxywrapperfromendpoint) eventually landed me here with a message that said the following:

> In Driver Hot-Swap V2, endpoints are automatically discovered and registered during the build process through compiler and linker analysis of the .shsept section, eliminating the need for manual endpoint registration.

Immediately I knew that I would need to reverse engineer the MSVC compiler to determine how to enable Driver Hot-Swap in my driver. If you have ever had to look into the MSVC compiler before you will know that there are several "undocumented" compiler and linker flags. _Typically_ these are delivered through `/d2` flag prefixes, which means that these options are passed to the `c2.dll` image - which is part of the MSVC compiler. `c2.dll` is the [back-end](https://devblogs.microsoft.com/cppblog/visual-studio-2017-throughput-improvements-and-advice/) for MSVC. My first inclination was to then go to `c2.dll` and start looking for strings - with the knowledge that any command line argument strings being handled in `c2.dll` would need to be prefixed with `/d2` when I actually did the compilation. This led me to find two strings: `SHSEndpointTable` and `SHSEndpointWrapperDetect` (with `SHS` standing for _Secure Hot-Swap_ based on the other function names present in this DLL).

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-4.png" alt="">

Also present was `SHPHotswap` (which is prefixed with `SHP`, or _Secure Hot Patch_). This is the `/d2SHPHotSwap` flag. Hot Patch, again, is relevant for our purposes because Hot Patch is responsible for Driver Hot-Swap's _data access_ juggling (like hot-patching global data references in a function in the "new" hot-swapped driver to instead point to the original driver which was hot-swapped out). What this flag technically is is a convenience wrapper around all of the Hot Patch compiler flags to effectively say: "Hey, every function could be a DriverProxy Endpoint function. Make sure that global data access goes through the special Hot Patch 'path'" - with that "path" just simply being a pointer value that can be patched with another pointer value.

In our example driver we also have a global variable which is exported for use by other drivers, and this global variable is accessed inside of a function used in the driver:

```c

//
// Our example structure
//
typedef struct _DRIVER_PROXY_EXAMPLE_STRUCT
{
	WCHAR* EmptyString;
	ULONG EmptyUint32;
	UINT16 EmptyUint16Array[2];
} DRIVER_PROXY_EXAMPLE_STRUCT, *PDRIVER_PROXY_EXAMPLE_STRUCT;

//
// Exported example global data that may be used elsewhere.
//
__declspec(dllexport)
DRIVER_PROXY_EXAMPLE_STRUCT g_GlobalDataForHotSwap = {0};
```

In this example, special care would need to be taken to ensure accesses to `g_GlobalDataForHotSwap` comply with Hot-Swap so that a new version of a driver is not accessing bogus data. In a typical example, a data access (on ARM64) to the `EmptyUint32` structure member would occur as follows:

```asm
ADRP REG, g_GlobalDataForHotSwap    ; Get the address of our global
STR REG1, [REG,#0x8]                ; Write to offset 8 (0x8) - which is our target EmptyUint32
```

```
5: kd> uf DriverProxy_ExampleDriver!ExampleCppFunc
DriverProxy_ExampleDriver!ExampleCppFunc [C:\Users\conno\source\repos\DriverProxy_Example\DriverProxy_Example\Main.cpp @ 39]:
   39 fffff802`710a1030 d10083ff sub         sp,sp,#0x20
   39 fffff802`710a1034 f90007e0 str         x0,[sp,#8]
   40 fffff802`710a1038 f94007e8 ldr         x8,[sp,#8]
   40 fffff802`710a103c f9400108 ldr         x8,[x8]
   40 fffff802`710a1040 f9000be8 str         x8,[sp,#0x10]
   41 fffff802`710a1044 f94007e8 ldr         x8,[sp,#8]
   41 fffff802`710a1048 91002108 add         x8,x8,#8
   41 fffff802`710a104c b9400108 ldr         w8,[x8]
   41 fffff802`710a1050 b90003e8 str         w8,[sp]
   42 fffff802`710a1054 f94007e8 ldr         x8,[sp,#8]
   42 fffff802`710a1058 91003108 add         x8,x8,#0xC
   42 fffff802`710a105c f9000fe8 str         x8,[sp,#0x18]
   48 fffff802`710a1060 b0000008 adrp        x8,DriverProxy_ExampleDriver!_imp_IoCreateDriverProxyExtension (fffff802`710a2000) // Offset from nt!IoCreateDriverProxyExtension
   48 fffff802`710a1064 f940f908 ldr         x8,[x8,#0x1F0]
   48 fffff802`710a1068 91002109 add         x9,x8,#8
   48 fffff802`710a106c 52800008 mov         w8,#0
   48 fffff802`710a1070 b9000128 str         w8,[x9]
   50 fffff802`710a1074 d2800000 mov         x0,#0
   50 fffff802`710a1078 910083ff add         sp,sp,#0x20
   50 fffff802`710a107c d65f03c0 ret
```

We can see above that instead of performing a data access like is done traditionally we _instead_ load a _pointer_ to our data which is stored at an offset (`0x1f0`) from the page containing `nt!IoCreateDriverProxyExtension` in our imports table (IAT) - which is the beginning of the imports table. The `add x9,x8,#8` then reaches our `EmptyUint32` member through that pointer. In this case it just so _happens_ that this page is the IAT - but in reality it could be any page with the right offset. Why is this the case?

What `/d2SHPHotSwap` will do is it will _never_ change the code itself (the `adrp`/`ldr` and the offset `0x1F0`). Instead, the _pointer_ stored in the slot at offset `0x1F0` can be updated with the necessary value to access the global data from the new driver _through_ the base/old driver.

These are the primary compiler flags used by Driver Hot-Swap specifically.

Now, although we now have the relevant compiler flags, the relevant linker flags are also needed. Linking, in the MSVC world, is done with `link.exe`. The way I was able to identify the relevant linker flag was by running [`strings`](https://learn.microsoft.com/en-us/sysinternals/downloads/strings) over `link.exe` for the term `shs` (Secure Hot-Swap).

```pwsh
PS C:\> strings -o "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207\bin\HostARM64\ARM64\link.exe"  | findstr "shs"
3116008:.shsept
3161576:shsendpointtable
3178296:shsendpointinfo
```

The next step in the process, with some relevant strings in-hand, was to look for where linker switches are handled. This is done in `link!ProcessLinkerSwitches`.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-4a.png" alt="">

After I identified the proper linker flag, the next step was to identify how it is actually used. Using trial-and-error, it was discovered that `/shsendpointtable` accepts an integer argument. This was identified by simply specifying _no_ arguments to the specified flag initially:

> LINK : fatal error LNK1146: no argument specified with option '/shsendpointtable

The next step was to start specifying some random values, starting with random strings (which led me to identify the next error):

> LINK : fatal error LNK1147: invalid number specified with option '/shsendpointtable:Test

This indicated, at this time, that the linker flag accepts integer values. Starting with a value of `0`, I received the following error:

> LINK : fatal error LNK1414: Image contains too many Secure Hot-Swap endpoints. Count = 1, Max Allowed = 0

This finally revealed what the linker flag was used for - it is to ensure developers know exactly how many functions should be present in their DriverProxy-enabled drivers.

Before moving on, it is worth mentioning a useful (for developers) compiler flag - `/d2SHSEndpointWrapperDetect`. This compiler flag is useful because it detects developer usage of Hot-Swap Endpoint functions which do _not_ go through DriverProxy-wrapper functions (as we will see later, and briefly mentioned before, you must call functions using the provided WDK wrapper functions). This goes for functions even exported for calling by the OS (like `DriverUnload`). You will get an error message, using this compiler flag, as follows:

> error C7036: Secure Hot-Swap Endpoint Wrapper Violation: (Line 82) Endpoint '__ref_DriverUnload' is used in DriverEntry without call to expected GetWrapper function '__imp_IofGetDriverProxyWrapperFromEndpoint

Moving on, using these compiler and linker flags when compiling a driver into Driver Hot-Swap support results in the insertion of a special PE section into the image called the `.shsept`, or Secure Hot-Swap Endpoint Table (SHSEPT) section.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-5.png" alt="">

This is where the last bit of public information about DriverProxy (besides the documented functions in the WDK, which we will get to later) comes in-handy! Although the Microsoft docs do not give additional information on any of the structure members, we have enough to achieve our goals. This image section starts with an [`IMAGE_HOTSWAP_ENDPOINT_INFO_HEADER_V2`](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-image_hotswap_endpoint_info_header_v2) structure. This header structure also possesses a `Count` member. It is not hard to deduce what "count" this structure tracks, as one of the other documented header structures is an [`IMAGE_HOTSWAP_ARM64_ENDPOINT_INFO_ENTRY_V2`](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-image_hotswap_arm64_endpoint_info_entry_v2) (or `_X64_` for x64 systems). What this means effectively is that the `.shsept` section is comprised of a header structure followed by an `ANYSIZE_ARRAY` of "endpoint information structures".

The "endpoint information structures" are mapped 1-1 with each function that is "driver proxy-able". These structures contain crucial metadata that the DriverProxy engine needs to know about, such as the number of parameters a function expects, the return value register, any stack storage function arguments may take up, the offset into the driver where the function resides, and the name of the structure. From here, it is possible to construct a simple C program which can parse the `.shsept` section of a driver.

```c
/**
*
* @brief Parses the .shsept section.
* @param[in] ShsEptSectionAddress - Base address of the .shsept section.
* @return ERROR_SUCCESS on success, otherwise appropriate Win32 error.
*
*/
static
uint32_t
ParseShsEptSection (
    _In_ void* ShsEptSectionAddress
    )
{
    uint32_t error;
    PIMAGE_HOTSWAP_ENDPOINT_INFO_HEADER_V2 header;
    PIMAGE_HOTSWAP_ARM64_ENDPOINT_INFO_ENTRY_V2 entry;
    bool anyHotSwapInfoPresent;
    uint32_t numOfEntries;

    error = ERROR_INVALID_PARAMETER;
    header = nullptr;
    entry = nullptr;
    anyHotSwapInfoPresent = false;
    numOfEntries = 0;

    header = (PIMAGE_HOTSWAP_ENDPOINT_INFO_HEADER_V2)(ShsEptSectionAddress);
    if (header == nullptr)
    {
        wprintf(L"[-] Error! Empty PIMAGE_HOTSWAP_ENDPOINT_INFO_HEADER_V2.\n");
        goto Exit;
    }

    numOfEntries = header->Count;
    if (numOfEntries == 0)
    {
        wprintf(L"[-] Error! No Driver Hot-Swap info present!\n");
        goto Exit;
    }

    wprintf(L"\n----------------Driver Hot-Swap Info (%d functions present)----------------\n", numOfEntries);

    //
    // Data begins right after the header.
    //
    entry = (PIMAGE_HOTSWAP_ARM64_ENDPOINT_INFO_ENTRY_V2)((const uint8_t*)(header) + sizeof(IMAGE_HOTSWAP_ENDPOINT_INFO_HEADER_V2));

    //
    // Iterate over our endpoint info!
    //
    for (uint32_t i = 0; i < numOfEntries; i++)
    {
        if (entry == nullptr)
        {
            break;
        }

        if (!anyHotSwapInfoPresent)
        {
            anyHotSwapInfoPresent = true;
        }

        wprintf(L"  [>] Function name: %S\n", (const char*)(&entry->Name));
        wprintf(L"      [>] Offset to function: %lx\n", entry->Common.Rva);

        //
        // N.B., DisplayDriverHotSwapReturnType is a simple wrapper that stringifies each supported type.
        //
        wprintf(L"  [>] %S\n", DisplayDriverHotSwapReturnType(entry->ReturnType));
        wprintf(L"  [>] Number of integer args: %d\n", entry->IntArgs);
        wprintf(L"  [>] Number of float args: %d\n", entry->FloatArgs);
        wprintf(L"  [>] Stack size needed for function args: %d\n", entry->ArgStackSize);
        wprintf(L"\n");

        //
        // Advance to the next variable-length entry using Common.Size.
        //
        entry = (PIMAGE_HOTSWAP_ARM64_ENDPOINT_INFO_ENTRY_V2)((const uint8_t*)(&entry->Common) + entry->Common.Size);
    }

    if (!anyHotSwapInfoPresent)
    {
        wprintf(L"[-] No Driver Hot-Swap info present!\n");
        goto Exit;
    }

    error = ERROR_SUCCESS;

Exit:
    return error;
}
```

In this example we have a sample driver, `DriverHotSwap.sys`, which compiles a few different functions for Driver Hot-Swap support.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-6.png" alt="">

> Note it is also possible to specify `/shsendpointinfo` to `dumpbin` on Windows in order to view the Driver Hot-Swap Endpoint Table.

The reader may also be interested to know that on my ARM64-based Surface Pro there are only 5 drivers which compile into Driver Hot-Swap support. 

- `acpi.sys`
- `cxltype3.sys`
- `pci.sys`
- `scmbus.sys`
- `stornvme.sys`

Out of these drivers, only `cxltype3.sys` actually _uses_ any of the DriverProxy functions documented by the WDK (with a fallback path if Driver Hot-Swap is not enabled) and appropriately uses [`IofGetDriverProxyWrapperFromEndpoint`](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-iofgetdriverproxywrapperfromendpoint) (via its `CxlType3GetDriverProxyWrappedEndpoint` function) to receive the wrapper which corresponds to the target function to-be-invoked.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-7.png" alt="">

With the knowledge in-hand as to how we located our compiler and linker flags, and being able to successfully compile a driver into Driver Hot-Swap support, the next step is to identify how Driver Hot-Swap is enabled, how to load our driver, and how Driver Hot-Swap internals work (as far as we can deduce without any dynamic analysis).

Driver Hot-Swap System Enablement
---

Driver Hot-Swap enablement system-wide begins technically in `winload.efi` - the Windows bootloader - but for our purposes we will start in NT. As mentioned, Driver Hot-Swap has a close relation to Hot Patch. This is why Driver Hot-Swap functionality is instantiated in the function `nt!MiInitializeHotPatches`. This function accepts one parameter - the loader block (`LOADER_PARAMETER_BLOCK`). The loader block carries information about supported Hot Patch functionality. Effectively, for Driver Hot-Swap to be enabled a few things must happen:

1. HVCI must be enabled (and the Secure Kernel must be enabled, which is redundant because HVCI requires SK) _and_
2. The loader block must have a valid "driver proxy reserve size" (used for Driver Proxy memory management) _or_
3. (Separately) the "system hot patch flags" which denote functionality must have bit 3 set (I did not investigate this any further)

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-8.png" alt="">

Now, the obvious question is - "if we require a 'driver proxy reserve size' - where does the loader block get it from?" Good question! If we take a look at `winload.efi`, we can see (once again) near the Hot Patch instantiation logic we _also_ see how `DriverProxyReserveSize` is populated in `winload!OslPrepareTarget` - which populates the loader block to pass to NT.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-9.png" alt="">

Now, here is the unfortunate reality of Windows systems (even ones running the latest Canary - now renamed to _Experimental, Future Platforms_ - build at the time of this blog post) - `DriverProxyReserveSize` is **ALWAYS** set to `0` currently - which means that Driver Hot-Swap will always not be _fully_ implemented (mainly just not "wired up") on Windows systems.

> In addition, there is a registry value in the key: `HKLM\System\CurrentControlSet\Control\Session Manager\Memory Management` - `DriverProxyTableSize`. This was deduced by the fact that there is - in the above screenshot - a `OslHotPatchTableSize` function with a corresponding registry key that is actually set on Windows systems today. The `DriverProxyTableSize` is present in symbols for NT, and the indication seems to be that the same logic will eventually be applied for Driver Hot-Swap (e.g., `OslDriverProxyTableSize` being set for `DriverProxyReserveSize`).

Now that we have an understanding of how Driver Hot-Swap enablement occurs, we can now move on to see how a driver which has compiled into Driver Hot-Swap support is loaded and how the feature is facilitated.

Driver Hot-Swap Image Loading
---

It should be no surprise, like most other load-time features on Windows (like Kernel CFG, Kernel CET, imports optimization, etc.) that images typically carry metadata about some feature they would like to enable in a special PE section (or elsewhere) and that the kernel loader is responsible for, inline of the load operation, facilitating enablement of said feature. This is also how Driver Hot-Swap works.

We will look at how _run-time_ drivers are opted-in to Driver Hot-Swap. For these types of drivers, everything begins in `nt!MmLoadSystemImageEx`, where the target driver is loaded.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-10.png" alt="">

> For the interested reader, a similar song-and-dance shown below occurs for boot-loaded drivers in `nt!MiInitializeLoadedModuleList` - each boot-driver then goes through a similar process via `nt!MiEnumerateSystemImages`.

Now, although we can see the (obvious) function name `nt!MiConfigureDriverProxyState` this is _not_ actually where our story begins! It actually begins in `nt!MiProcessKernelCfgImage` - where KCFG is handled. `nt!MiProcessKernelCfgImage` is responsible for calling into `nt!MiMarkKernelImageCfgBits`. This function, as we know, is responsible for having the appropriate bits corresponding to our indirect call targets (really KCFG-protected functions/valid call targets) set in the global KCFG bitmap.

One of the first things that this function does is look for the presence of the `.shsept` section in a particular driver being loaded. 

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-11.png" alt="">

If Driver Hot-Swap Endpoint information is available (via this image section) the next check is for `HotPatchFlags.DriverHotSwapEnabled` - which we saw previously-configured in `nt!MiInitializeHotPatches`. This bit was set if there was a valid Driver Proxy table reserve size present. When these conditions are true, a call into `nt!MmGetLoadedModuleDriverProxyEndpointTableAddress` occurs (seen in the image above).

> Before moving on I think it is worth mentioning that the `.shsept` section is the Driver Hot-Swap Endpoint Table. This is _not_ the Driver Proxy Table being mentioned here (although information from the `.shsept` is used to populate the Driver Proxy Table).

Now, we already have the `.shsept` section - so obviously this function does not just get this address in-memory for us. Instead, although _Windows Internals 7th Edition, Part 2_ makes no reference to Driver Hot-Swap at all - it is a good reference to try to help us understand what is going on here. Recall previously that the "driver proxy reserve size" and "hot swap reserve size" are referred to as a _table_ in the registry (`HotPatchTableSize` and `DriverProxyTableSize`). In _Windows Internals_ we read the following:

> Hot patching is enabled only if the `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\HotPatchTableSize` registry value is a multiple of a standard memory page size (4,096). Indeed, when hot patching is enabled, every image that is mapped in the virtual address space needs to have a certain amount of virtual address space reserved immediately after the image itself. This reserved space is used for the image’s hot patch address table (HPAT, not to be confused with the hot patch table). The HPAT is used to minimize the amount of padding necessary for each function to be patched by storing the address of the new function in the patched image.

So, what `nt!MmGetLoadedModuleDriverProxyEndpointTableAddress` _actually_ does is calculate (the keyword here is _calculate_ because the memory has not yet been reserved, and we will see later that the Secure Kernel will have something to say about this memory!) where the Driver Proxy Table _reserved_ section starts. Just like Hot Patch, some memory is reserved (note that the word _reserved_ is used here - as we are not actually taking up physical memory space) _directly after_ the loaded-image for information related to Driver Hot-Swap. `nt!MmGetLoadedModuleDriverProxyEndpointTableAddress` directly calls `nt!MmGetLoadedModuleImageAdditionalTablesAddress` to extract this information.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-12.png" alt="">

As mentioned, Driver Hot-Swap is not enabled on systems today for Windows - so we really don't know what the size of the table would be (and it is not just the fact, like Hot Patch, that the _lack_ of this registry key means the feature is not enabled. As we will see later, the Secure Kernel has more that is _implemented_ but not wired-up). We do know, however, that it is configurable and likely overridable in code as well if there is not enough room (with no way currently to be 100% sure). We will see later that this value is used by the Secure Kernel also. In fact, the only reference to "Driver Proxy Table" exists in Secure Kernel as we will see later, which could help glean the layout of this table (in combination with an understanding of the layout of the _Hotpatch Address Table_, or [HPAT](https://techcommunity.microsoft.com/blog/windowsosplatform/hotpatching-on-windows/2959541)). As we can recall, the Driver Hot-Swap patent also makes reference to a "[Driver] proxy endpoint table" which is referenced from the DriverProxy _extension_ (the opaque type created when registering with the DriverProxy system).

Once KCFG has enforced its will, execution then eventually does come to `nt!MiConfigureDriverProxyState`, as we previously saw. `nt!MiConfigureDriverProxyState` is responsible for invoking the `SECURESERVICE_DRIVER_PROXY_WRAPPER_SECTIONS_CREATE_FROM_IMAGE` [Secure Call](https://connormcgarr.github.io/secure-calls-and-skbridge/). The Secure Kernel is involved here, as we will see, to preserve the integrity of the Driver Hot-Swap data by validating it and performing the necessary memory mappings - while also having [HyperGuard](https://windows-internals.com/hyperguard-secure-kernel-patch-guard-part-1-skpg-initialization/) protect the relevant in-memory structures.

An interesting thing to note here is that if an image has Hot Patch metadata associated with it (e.g., it needs Hot Patch help) `nt!MiConfigureDriverProxyState` does _not_ make the secure call. We will see this later-on, but this is because of the fact if a new driver is going to be hot-swapped in for the current driver, that driver may have Hot Patch information available due to the fact that global data access, like we previously-talked about, requires patching (and most production drivers will because most perform global data access at some point). These drivers go through a different path via Hot Patch that we will see later.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-13.png" alt="">

The kernel loader entry (LdrEntry), `SectionPointer` (which is _not_ a `SECTION` object but, instead, a `SECTION_OBJECT_POINTERS` pointer) backing the image, and the image base address in VTL 0 are all shipped to VTL 1.

This is about the time where our unfortunate reality sets in. Currently (as of the time of this blog post) there is no implemented Secure Call handler on the Secure Kernel side for `SECURESERVICE_DRIVER_PROXY_WRAPPER_SECTIONS_CREATE_FROM_IMAGE`. This means that even if Driver Proxy could be enabled by patching some values in NT, the Secure Call in its current state would cause a system crash (as the Secure Kernel will crash _by design_ if any invalid Secure Call Number is passed to the Secure Kernel for servicing). This is where we have to use a bit of context clues as to what might occur at this point (note that several of the Secure Calls related to Driver Proxy in the `SKSERVICE` enum are not applicable to us because Driver Hot-Swap Version 2 does _not_ use manual registration - which is what many of the other calls are for).

Secure Kernel Driver Proxy Handling (Initial Driver Load)
---
As we just mentioned in the last section, Driver Hot-Swap interacts with the Secure Kernel in one of two ways:
1. The initial "base" driver sends its information over via the `SECURESERVICE_DRIVER_PROXY_WRAPPER_SECTIONS_CREATE_FROM_IMAGE` Secure Call
2. The subsequent "to hot-swap for" driver (which replaces the base driver in-memory without a reboot/etc.), which has Hot Patch information available, goes through the Hot Patch "path" (shown later).

For our purposes we will start with the initial driver load via Secure Call. We saw that the `SECURESERVICE_DRIVER_PROXY_WRAPPER_SECTIONS_CREATE_FROM_IMAGE` call occurs via `nt!VslDriverProxyCreateStateFromImage` (through driver load). We also know that _currently_ there is no direct Secure Call handler for this function today. Based on the name of the Secure Call, which says "create from image" the closest option we have in Secure Kernel is `securekernel!SkmiCaptureDriverProxyEndpointState`. This function has the following prototype:

```c
NTSTATUS
SkmiCaptureDriverProxyEndpointState (
    _In_ PVOID HotPatchImageNar,
    _In_ PVOID BaseImageNar,
    _In_ KLDR_DATA_TABLE_ENTRY* BaseImageLdrEntry,
    _In_ SECTION_OBJECT_POINTERS* HotPatchImageSectionPtr,
    _Out_ PBOOLEAN ShsEndpointInfoPresent
    );
```

Now, you may be wondering a few things - firstly, how did we determine the prototype? Also - what is a NAR and, additionally, why is Hot Patch already involved so quickly?

Recall that a NAR is a _Normal Address Range_ structure that the Secure Kernel uses to track (generally speaking, with some nuance) ranges of memory associated with loaded images in VTL 0. Next, the last question is easier to answer first. Recall that currently there _is no_ dedicated `SECURESERVICE_DRIVER_PROXY_WRAPPER_SECTIONS_CREATE_FROM_IMAGE` Secure Call handler in the Secure Kernel. That means we had to look for the highest-level function related to Driver Hot-Swap - and that was this function. _Technically_ this function is used in an operation where the _new_ driver (the driver we are going to hot-swap in) is being loaded, while we are fixing up the hot patches (because, like we have said a few times now, new Driver Hot-Swap drivers will likely have hot patch information available as a result of data accesses).

The point of me saying this is that there is no "initial load" handling right now, and we will instead move on to answering our first question - how did we determine these parameters? We will (for now) have to leave the reader disappointed unfortunately and just move on to when Hot Patch "triggers" Hot-Swap capturing and instantiation (though, don't worry, most of what you will see in the next section will be applicable to the initial loading of the "base" driver. That will still require capturing the Driver Hot-Swap information from the driver, even when we are doing the Hot Patch - so the information is still applicable).

Secure Kernel Driver Proxy Handling (Hot Patch Application)
---

The foundational place to determine the parameters supplied for a Secure [Hot] Patch (a Hot Patch which will patch a driver loaded in VTL 0 with HVCI enabled) begins in `nt!MiApplyHotPatchToDriver`. If the Secure Kernel is not running (not [Virtualization-Based Security](https://connormcgarr.github.io/hvci/)), note that Hot Patch doesn't allow kernel-mode software in VTL 0 to be patched because the Secure Kernel is required to validate and secure the patch.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-14.png" alt="">

It is pretty easy to deduce the parameters of this function, seeing that `nt!PsLoadedModuleList` is present - which is known to be a list of `KLDR_DATA_TABLE_ENTRY` structures representing every loaded module. The other main piece is `MI_LDR_DATA_TABLE_ENTRY`, which is the _memory-manager's portion_ of the loader data for an image. The way we determined that this was `MI_LDR_DATA_TABLE_ENTRY` is that the raw assembly showed an offset outside of the range of `KLDR_DATA_TABLE_ENTRY` was being used, so the thought process was that there was some structure which _contained_ a `KLDR_DATA_TABLE_ENTRY` structure but was itself larger. From there, it was fairly-trivial to determine all of the other parameters by simply investigating callers of this function, and where the other parameters are used in subsequent calls from `nt!MiApplyHotPatchToDriver`.

What `nt!MiApplyHotPatchToDriver` does is it will - from an already-opened "Hot Patch Image File" (which is simply the driver to-be-loaded which contains and provides the Hot Patch data) - iterate over all of the loaded images in kernel mode. This function will then check if the Hot Patch Image corresponds to any already-loaded image in memory and, if it does, it will call into `nt!MiApplyHotPatchToLoadedDriver`. `nt!MiApplyHotPatchToLoadedDriver` will perform a few steps which are not wholly relevant to this blog post (like making the `SECURESERVICE_PREPARE_DRIVER_FOR_HOT_PATCH` Secure Call) - but, importantly, it effectively forwards the parameters on to `nt!MiApplyDriverHotPatch`, which maintains the following function prototype:

```c
NTSTATUS
MiApplyDriverHotPatch (
    _In_ KLDR_DATA_TABLE_ENTRY* HotPatchImageLdrEntry,
    _In_ KLDR_DATA_TABLE_ENTRY* BaseImageLdrEntry,
    _In_ CONTROL_AREA* HotPatchImageCa
    );
```

> "Base Image" refers to the image which will be patched/has no patches.

`nt!MiApplyDriverHotPatch` is our first indication - on the "Hot Patch side-of-things" - that Driver Hot-Swap is involved:

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-15.png" alt="">

As we can see above, the _documented_ flag `IMAGE_HOT_PATCH_INFO_FLAG_HOTSWAP` (`Flags` from `IMAGE_HOT_PATCH_INFO`, which is _also_ documented) is checked for a special Hot Patch path. If KCFG is enabled and if this flag is specified, we send everything in the Hot Patch Image through KCFG. This is a special step which must happen for two reasons:
1. Driver Hot-Swap Endpoint targets, as we saw earlier, are basically any function the driver exports for use elsewhere - which are _always_ valid CFG call targets
2. Hot Patch Images are _special_ types of images that typically have a different flow in the kernel-mode image load process. Hot Patch Images always skip KCFG, so we must specially send the driver through KCFG support.

Again - the key to remember here is that typically a Hot Patch Image doesn't end up getting treated as a "full image". However, with Driver Hot-Swap the indication is that the driver which will be a drop-in replacement driver contains _much more_ than just a few functions to hot patch and, therefore, we _do_ need to treat this driver more like a "full image" - like, as we just mentioned, marking everything as a valid call target in KCFG.

Once KCFG has been rectified, the last step is the `SECURESERVICE_APPLY_HOT_PATCH` Secure Call via `VslApplyHotPatch`, which has the following prototype:

```c
NTSTATUS
VslApplyHotPatch (
    _In_ PVOID HotPatchImageSecureImageHandle,
    _In_ SECTION_OBJECT_POINTERS* HotPatchImageSectionPtr,
    _In_ PVOID BaseImageBaseAddress,
    _In_ KLDR_DATA_TABLE_ENTRY* BaseImageLdrEntry,
    _In_ PVOID HotPatchImageBaseAddress,
    _In_ KLDR_DATA_TABLE_ENTRY* HotPatchImageLdrEntry
    );
```

Of note is the `HotPatchImageSecureImageHandle`, which is a [Secure Image Object](https://connormcgarr.github.io/secure-images/) handle.

On the Secure Kernel side the handler for this Secure Call is `securekernel!SkmmApplyHotPatch`. This function is responsible for creating two _patch contexts_ - which are undocumented/private contexts leveraged by the Secure Kernel to pull in various information needed during the patch process in order to support several hot patch scenarios (not just drivers, but also Isolated User Mode processes, etc.). Notably it is fairly easy to ascertain that these contexts contain information needed, most importantly the NARs for each of the images (there is a function called `securekernel!SkmiCleanupDriverPatchContext` which, if you follow execution and knowing it accepts a pointer to a context to destroy, you can see that on this version of Windows `PatchCtx + 0x20` points to a NAR structure).

The Patch context structure for both the Hot Patch Image and the Base Image are passed then to `securekernel!SkmiApplyHotPatch`, along with the `IMAGE_HOT_PATCH_INFO` for the Hot Patch Image.

```c
NTSTATUS
SkmiApplyHotPatch (
    _In_ PVOID BaseImagePatchCtx,
    _In_ PVOID HotPatchImagePatchCtx,
    _In_ IMAGE_HOT_PATCH_INFO* HotPatchImageHotPatchInfo
    );
```

This function is then finally responsible for calling into our Driver Proxy functionality. During a Hot Patch operation in the Secure Kernel, an attempt is _always_ made to resolve any present Driver Hot-Swap information. This is done when the Secure Kernel calls into `securekernel!SkmiCaptureDriverProxyEndpointState`. We know that, from our analysis, the patch contexts - at offset `0x20` - contain the NARs for each image. Using this, plus being able to track our original Secure Call arguments and trace where they are used, we come to the following prototype:

```c
NTSTATUS
SkmiCaptureDriverProxyEndpointState (
    _In_ PVOID HotPatchImageNar,
    _In_ PVOID BaseImageNar,
    _In_ KLDR_DATA_TABLE_ENTRY* BaseImageLdrEntry,
    _In_ SECTION_OBJECT_POINTERS* HotPatchImageSectionPtr,
    _Out_ PBOOLEAN ShsEndpointInfoPresent
    );
```

This function will only attempt to capture our Driver Proxy info if it is present, and will continue the Hot Patch process if it is not present. Using again the same checks as NT, this function will only allow Driver Hot-Swap to be instantiated if `SkmiDriverProxyReservePages` (which comes from the Secure Kernel's loader block) and HVCI are enabled.

`securekernel!SkmiCaptureDriverProxyEndpointState` begins by calling into `securekernel!SkmiCopyDriverProxyEndpointInfoFromImage`. `securekernel!SkmiCopyDriverProxyEndpointInfoFromImage` handles two types of drivers: runtime and boot-load drivers.

Boot-loaded drivers do not have an associated Secure Image (SKIMAGE) object. Because of this, boot-loaded drivers go through their own Driver Proxy validation and information gathering phase (in `securekernel!SkmiConfigureBootDriverPages`). `securekernel!SkmiCopyDriverProxyEndpointInfoFromImage` is only for runtime drivers, and the flow for the song-and-dance between NT and SK is that when the drop-in Driver Hot-Swap driver is being loaded (with our Hot Patch data), the Secure Image object has already been created previously through the normal [Secure Image creation](https://connormcgarr.github.io/secure-images/) flow.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-16.png" alt="">

The observant reader may notice that the above image introduces two artifacts we have not yet mentioned:
1. "Driver Proxy Info" is located at offset `0xC0` inside of the NAR
2. The Secure Image object is located at offset `0x30` inside of the NAR

First, we know that the Secure Image object of a driver is _always_ tracked by the associated NAR. This comes directly from _Windows Internals 7th Edition, Part 2_. However, you can validate this yourself because of the fact that the Secure Kernel still implements an Object-Manager-based object system. This means that there are object types which are tracked through the symbols - and one of those is `SkmiImageType` (an SKIMAGE object). In `securekernel!SkmiReserveNar`, one can see that the handle to an SKIMAGE object is located in the NAR (and, on this machine, that is `NAR + 0x30`).

Next, the Driver Proxy info. We should begin by mentioning that there is a prefix we have not mentioned yet - which is `Dpx`. This is for "Driver Proxy". The way this was identified was simply by examining the contents of all Secure Kernel Driver Hot-Swap functions, and you can see some of them (like `securekernel!SkmiPopulateSingleImageEndpointInfo`) reference `securekernel!Dpx...` functions (and they also exist in NT. We will get to all of this later).

The reason I mention `Dpx` is that `securekernel!SkmiReserveNar` is where one can understand more about this Driver Proxy info. As part of the NAR creation process for an image, an allocation is made with the `Dprx` pool tag.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-17.png" alt="">

Look familiar? Searching for this pool tag across the system too yields a few more results (none of which are relevant at this point in the blog post). This "Driver Proxy info" could also be referred to as _Driver Proxy Context_ as well.

Moving on, after we have mapped the driver into Secure Kernel (we do this so we have a private copy in SK that we can operate on directly to parse out the relevant info from the image safely), we simply get our `IMAGE_NT_HEADERS` and pass them to `securekernel!SkmiCopyDriverProxyEndpointInfoFromNtHeader` so that we can extract our `.shsept` section. `securekernel!SkmiCopyDriverProxyEndpointInfoFromNtHeader` simply copies the entire PE section and returns it to the caller. This is just then bubbled back up to where we originally started: `securekernel!SkmiCaptureDriverProxyEndpointState`.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-18.png" alt="">

`securekernel!SkmiCaptureDriverProxyEndpointState` continues by starting our basic filling-out of our new driver's Driver Hot-Swap data, along with comparing it against our base image data (and validating the `.shsept` of the new image). 

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-19.png" alt="">

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-20.png" alt="">

Now, one thing you will notice is that _before_ we actually validate our new image's Driver Proxy info, we first call `securekernel!SkmiMapEndpointWrapperSections`. You may recall earlier in the blog post we had already talked about how there is memory reserved at the end of each image for not only Hot Patch data (HPAT) but, now, the Driver Proxy Table. `securekernel!SkmiMapEndpointWrapperSections` is responsible for now actually mapping this memory into SK, and the rest of this function is going to be responsible for not only copying our Driver Proxy info into this mapping, but also validating this data.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-21.png" alt="">

> From here on we will refer to this mapping as "the Driver Proxy Table". The `.shsept` section is instead the Driver Hot-Swap _Endpoint_ Table.

You will also notice a random value of `4` being used above. This value is directly passed as an _index_ into the `securekernel!SkmiProtectionToPte` array.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-22.png" alt="">

This, just like in the "normal NT world" is `READ_WRITE` - giving the Secure Kernel the ability to write to this mapping (which indicates this step is preparatory for constructing the Driver Proxy Table). We will see later that when we finalize everything, these permissions will change.

Based on the above information, you can now see why the Secure Kernel is involved! By using the Secure Kernel we have a primitive to securely map the relevant data into the SK address space that we want to validate, but we can perform the actual memory-mapping here after our validation and then, later, have that reflected in NT. The beautiful part, however, is that we can have the Driver Proxy Table not only monitored by HyperGuard, as we mentioned earlier - but we can also set a read-only entry in the VTL 0 SLAT table (similar to Kernel Data Protection) so that no modification can occur to this table in VTL 0! Very neat!

After the memory mapping for our Driver Proxy Table becomes available in the Secure Kernel, we then turn our attention to the Secure Kernel's Driver Hot-Swap Endpoint Table validation implementation, via `securekernel!SkmiValidateDriverProxyEndpointInfo`.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-23.png" alt="">

We begin here by coordinating with KCFG. Although at this point we technically only _reserved_ our KCFG bitmap pages, we now actually map the KCFG bitmap pages and ensure our Driver Hot-Swap Endpoint functions are valid KCFG call targets. After this basic validation comes the validation of the `.shsept` section. This begins by iterating over each of the entries in the image section and ensuring that there is enough room in the Driver Proxy Table to store our entries.

After validating there is enough space left the next step is to validate all of our Driver Hot-Swap Endpoint function names (which are embedded in the Hot-Swap entries through an `ANYSIZE_ARRAY`) by ensuring all of the data provided by the `.shsept` sections contains enough room for the names themselves.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-24.png" alt="">

After all of the structures are validated, they are inserted into an array which manages them all. This array simply is used later as an optimization to easily search through the array for any duplicate Driver Hot-Swap Endpoint function names.

The next step performed in the validation routine is actually on the Driver Proxy Table itself.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-25.png" alt="">

Again, this is a few times now where the reader may wonder - how do you already know "_X_"? As we have shown before, it can only be known - for example - that the Driver Proxy Info managed by the NAR contains an AVL tree of all of the Hot-Swap Endpoints by completing all of the reverse engineering. But, if you view the execution flows logically in the Secure Kernel, it will not lead you _directly_ to this information until later (and also coupled with the fact that we have no Secure Call handler for our Driver Proxy Secure Calls).

Taking a small step back for a second, a function (which we will not get into right now) named `securekernel!SkmiPopulateSingleImageEndpointInfo` gives some clues to the additional layout of our Driver Proxy Info/Context:

```c
RtlAvlRemoveNode((driverProxyInfo + 0x28), driverProxyInfoNode);
```

Using our Driver Proxy Info at offset `0x28` on this build, we can see that the name of the function being called indicates that this pointer is _some sort_ of AVL tree used to manage some data. Next, however, would be the Driver Proxy Table and all of this random "indexing" going on. We will briefly show it now, but will go over it later in more detail. Effectively the count from the Driver Hot-Swap Endpoint table info is provided to `securekernel!SkmiExpandDriverProxyTableInternal` in the following manner:

```c
//  
// driverProxyEndpointTableCount >> 6 is an optimization which essentially does
// count / 64. This is to determine "how many 'whatever 64 is' we need for all of our endpoints".
// The +1 is to round up as well.
//  
status = SkmiExpandDriverProxyTableInternal(BaseImageNar,
                                            BaseImageLdrEntry,
                                            (driverProxyEndpointTableCount >> 6) + 1);

```

Now, we will talk more later, but in `securekernel!SkmiExpandDriverProxyTableInternal` the result of `count / 64` is converted into a "number of pages" (e.g., result of `count / 64` multiplied by 2). Giving a brief glance now, this value is used to allocate some additional PTEs based on the number of Driver Proxy pages currently in use.

```c
numPagesNeeded = 2 * NumOf64ValuesNeeded;

//
// (...)snip(...)
//

ptes = SkmiAllocateSystemPtes(&SkmiSystemPtes,
                              (numPagesNeeded - numberOfDriverProxyPages));
```

This indicates that we will be storing our Driver Hot-Swap Endpoints in some sort of "grouping" which supports 64 values, where each value represents one endpoint (we don't know if this is number of structures, bits, bytes, etc. yet - just that we have a grouping of 64). However, we can further see that `numPagesNeeded` is computed by a typical `Value / PAGE_SIZE` operation - but instead we take our 64 count and multiply it by 2 (double it).

What this actually indicates is that these groups of 64 require two pages - indicating that we require _page-pairs_ for our Driver Proxy Table entries. This indicates that each pair seems to hold 64 endpoints (meaning a single page holds 64 entries). As we will see later, each Driver Proxy Table endpoint contains an entry on _each_ page in the pair. One entry goes on the _data_ page and an entry goes on the _code_ page. So, again, a Driver Proxy Endpoint is split between the two pages - its data information goes on a page which is dedicated to data (and that page contains data information for _other_ endpoints as well) and its code information goes on a _separate_ code page (which contains other code information for other endpoints as well). There are 64 groupings of code and data, split across two pages - and each page can hold 64 of "its type" (meaning 64 entries on the data page for up to 64 endpoints, and 64 entries on a code page for up to 64 endpoints). This means that 2 pages can represent 64 endpoints.

So, going back to our original point - what this means for us is that:

1. Our Driver Proxy Info/Context contains some sort of AVL tree
2. Driver Hot-Swap Endpoint Table count is converted to a "number of _pages needed_ - plus our round up value" (`(count / 64 + 1) * 2`). This really is "64 groupings of code and data" which is split across two pages - one for code and one for data.

This means that each page is just an _array_ of entries (prefixed with a header per-page as we will see later). As a side note, we may interchangeably use the term "array" and "entries on the page".

Coming back now to `securekernel!SkmiValidateDriverProxyEndpointInfo`, we can clearly see that the Driver Proxy Table is indexed using a value provided by a node of the AVL tree (we will get to the layout of this later). This indicates that the Driver Proxy Table is effectively just a table which contains _pairs_ of pages, with the AVL tree containing the index of the appropriate page-pair that represents the target endpoint (technically, as we will see later, the appropriate _entry_ in the page-pair - but we are not yet there).

```
| Kernel-Mode Image | HPAT | Driver Proxy Table [Pair 0 (2 pages, data + code) | Pair 1 (2 pages, data + code) | Pair N (2 pages, data + code)] |
```

What these pairs contain, however, we do not yet know at this point.

Moving on now, we invoke `securekernel!DpxGetCondensedNumberOfParameters` which returns _in a single value_ the required register pairs (remember some arguments may be passed on the stack, some are integer-only) needed. This entire process continues in a loop, over each of the Driver Hot-Swap Endpoint Table entries in the `.shsept` section (based on the outside loop, which is the `for ( i = (ShsEndpointTableSectionCopy + size); i < endOfDriverProxyInfo; i = (i + i->Common.Size) )` loop). This is how all of our information is validated.

After the information is validated, we unmap our Driver Proxy Table mapping (this is because we will want to do the "final" operation in one-go later). The count of the number of endpoints is passed, finally, to `securekernel!SkmiExpandDriverProxyTableInternal`, which will allow us to have an understanding of the full layout of the Driver Proxy Table itself.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-26.png" alt="">

`securekernel!SkmiExpandDriverProxyTableInternal` begins by determining a few things. Namely:
1. How many page-pairs are needed for the table (because we are in the process of expanding the table)
2. How much memory (specifically how many PTEs do we need to allocate for the mapping) are required for page-pairs for the Driver Proxy Table

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-27.png" alt="">

You'll also notice that `securekernel!SkmiExpandDriverProxyTableInternal` will operate on our _base_ image - not the new image to be Hot-Swapped in. This is because the table in the base image will _contain_ all of the information we need to eventually perform the swap operation itself. We will see this later.

In addition, the Secure Kernel will begin to prepare the Secure Kernel Patch Guard (SKPG), or HyperGuard, context needed in order to protect this new memory via HyperGuard. This is achieved via `securekernel!SkmiCreateDriverProxyHyperguardContext` - passing in the NAR for the base image. This context is used later to actually protect these pages via HyperGuard.

Once we have allocated our PTEs in order to map the additional memory we need in the Driver Proxy Table, we can finally start to glean the layout of this table. In a loop, for the pages we need for the table, the Secure Kernel will perform a _Normal Call_ (a call from SK into NT) which results in `nt!MmMapDriverTablePage` being called. 

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-28.png" alt="">

There are a few things of interest here to note. Firstly, we have a new field in the NAR we haven't talked about yet - which is `NAR + 0x18` on this build - which is the base address described by this NAR (this can be determined from `securekernel!SkmiReserveNar` by looking at writes to this offset).

Next we see a `dataOrCode` allocation. We will talk about this shortly, as a future screenshot will give context surrounding this. Additionally, we can see where our Normal Call occurs to actually have the Secure Kernel _map_ the Driver Proxy Table page into the image in VTL 0. You will notice, however, a peculiar `i & 1` operation.

If we actually peek at `securekernel!SkmiMapDriverTablePage` we can see what this operation does. This operation is used to determine if this page should be mapped as a _code_ page or as a _data_ (read-only) page (yes, the Driver Proxy Table does contain executable code!)

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-29.png" alt="">

> As a point of contention, there is no good way other than reverse engineering how the value is used further, to know that this is a PTE mask. I have done exploitation enough and PTE corruption to know what a "valid" mask looks like, but another hint is that this value is used in a call to `SKMI_WRITE_PTE_WORKER`.

This now shines a light on our previous finding that the Driver Proxy Table contains _pairings_ - and these pairings are for both _code_ and _data_ (note that the "data" here is the Driver Proxy Table's own data, like the target functions for each endpoint - _not_ the driver's global data, which is handled by Hot Patch).

So, as mentioned, the `i & 1` operation is to determine if this is a data or code page. The Driver Proxy Table entries apparently _start_ with a data page, because the first loop iteration will always start with `0` and default to the "data" branch.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-30.png" alt="">

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-31.png" alt="">

Now, before moving on - you may be curious about our `Dpx` functions which are embedded into every code entry, and our `SkmiDriverProxyWrappedEndpointCall` that is included at the start of every data page. Starting with the `Dpx` functions - these are (in my opinion) slightly misleading in terms of name. Firstly, it is worth mentioning the expand table function copies these functions _byte-for-byte_ into the table - we don't have a pointer (because NT cannot access SK) _with the exception of_ `securekernel!SkmiDriverProxyWrappedEndpointCall` - but we will see shortly that this value is updated with a pointer from NT, so all is well.

Now, what the `Dpx` function(s) technically do is acquire the target Driver Hot-Swap Endpoint information from the table (acquires it) and calls into the Driver Proxy "call endpoint function" function.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-32.png" alt="">

The function, at the assembly level (it is an assembly thunk), does the following:

1. The address of the current instruction (meaning the address of _this_ copy of `DpxEndpointDataAcquisition` in the table) is loaded into the `xip0` (alias for `X16` register used as a "scratch" register for temporarily holding data in the middle of a function call) register
2. The next instruction (the `sub` operation) effectively does a `1 << 0xC` operation - which, as we know from our page operations, this effectively means `0x1000`. This will do the following: `xip0 = xip0 - 0x1000`. This retrieves the page _before_ the `DpxEndpointDataAcquisition` function
3. The `and` operation then performs a page-align operation (`0x1000` = `PAGE_SIZE` on our system). This value is then placed into `XIP1` - aka `X17` - another scratch register. We need to align because our current entry may be in the middle of a page, and we need to "round down" to find the beginning of the page.
4. The pointer at offset `0x8` is loaded into register
5. A jump (`br`, not a call - so the target returns directly to our original caller) is made to said pointer

Now that we understand this at a literal level, let's apply what we have learned so far. Remember, each Endpoint is represented across _two_ pages (one for code, and one for data). We saw from our previous analysis that the _data_ segment contains a _pointer_ to `securekernel!SkmiDriverProxyWrappedEndpointCall` (this itself is just a pointer, and not executable code).

So what this operation does (the `DpxEndpointDataAcquisition` operation) is it takes **this** (the current) code portion of the entry in the table and it attempts to locate its corresponding _data_ entry in the data page which comes before it (as we mentioned, the data page comes first). The data page contains the `securekernel!SkmiDriverProxyWrappedEndpointCall` at an offset of `0x8`

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-33.png" alt="">

Effectively, the data acquisition function allows us to call into `securekernel!SkmiDriverProxyWrappedEndpointCall` for our corresponding entry in the table! Now, we know that `securekernel!SkmiDriverProxyWrappedEndpointCall` is only a _pointer_ to some code which obviously is executable - but where does this come from?

This actually is a pointer to a brand new PE section in NT - which is the `.DRVPRX` section.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-34.png" alt="">

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-35.png" alt="">

`.DRVPRX` is a dedicated section which only has one page of executable code. The only code which is present, other than padding, is `nt!DpxEndpointWrappedCall`.

`nt!DpxEndpointWrappedCall` is extremely important, and it is what (theoretically, we have no way to know at this point because it is not wired up) is called when a developer invokes a call to a target function that is guarded by Driver Hot-Swap (this would be done via `IoGetDriverProxyWrapperFromEndpoint` and by invoking the wrapper. At the conclusion of the blog post I have a link to my GitHub where my example code exists - although nothing will work today on Windows because it is not wired up in the OS). This function is responsible for all of the synchronization primitives mentioned in the patent (via `nt!DpxAcquireSimpleRundown`). `nt!DpxAcquireSimpleRundown` first increments a simple atomic counter (per-CPU) which marks our call as in-flight, and is decremented once our call finishes (via `nt!DpxReleaseSimpleRundown`). If a "blocked" bit is set in the counter (presumably by the swapping mechanism), `nt!KeYieldProcessorEx` is called to spin on the current CPU until the block is lifted.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-44.png" alt="">

The target function to call is located in our Driver Proxy Table entry, at an offset of either `0x0` or `0x8`. However, there is something we haven't gotten to yet (which we will show later) - and that is the "data page 0". The first data page in the Driver Proxy Table contains an _index_ (at offset `0x18`) to select which of the two functions is used (as we will see later). But for all intents-and-purposes, the gist here is that we are calling the function specified by `.shsept`!

Moving on, what the Secure Kernel does at this point is it writes the _address_ of `nt!DpxEndpointWrappedCall` (computed from the `.DRVPRX` section of NT) into the data page of the Driver Proxy Table in the Secure Kernel mapping, so it can be protected by SK via VTL 0 SLAT entries!

Back to our expand table functionality - `securekernel!SkmiExpandDriverProxyTableInternal` - this function finishes by adding the newly-mapped Driver Proxy Table pages to the HyperGuard [Extent](https://windows-internals.com/hyperguard-secure-kernel-patch-guard-part-2-skpg-extents/) responsible for protecting this table.

At this point the _base driver_ has had its Driver Proxy Table, located after the HPAT at the end of the image, updated with the new Driver Hot-Swap Endpoint information from the _new_ driver to-be-loaded.

Finally, `securekernel!SkmiPopulateUnpopulateDriverProxyEndpointInfo` is called to actually _populate_ the missing information in the table. 

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-36.png" alt="">

```c
NTSTATUS
SkmiPopulateUnpopulateDriverProxyEndpointInfo (
    _In_ IMAGE_HOTSWAP_ENDPOINT_INFO_HEADER_V2* ShsEndpointTableCopy,
    _In_ ULONG ShsEndpointTableSectionSize,
    _In_ PVOID HotPatchImageNar,
    _In_ PVOID BaseImageNar,
    _In_ PVOID DriverProxyTableMapping,
    _In_ BOOLEAN Populate
    );
```

The function, again, starts by iterating over all of our data from the `.shsept` section once more, and passing every endpoint target to `securekernel!SkmiPopulateSingleImageEndpointInfo`.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-37.png" alt="">

Starting with the need for the KCFG bitmap pages pointer - `securekernel!SkmiPopulateSingleImageEndpointInfo` is responsible for marking each of the endpoints as a valid call target in the KCFG bitmap in this function.

The main functionality for Driver Proxy Endpoint registration (yes, we have prepared most of our data structures at this point - but I mean the actual registration of our target functions) occurs in `securekernel!SkmiPopulateSingleImageEndpointInfo`.

This function is responsible for creating the corresponding Driver Proxy info's AVL tree node and actually registering the target function to be called by Driver Hot-Swap when an endpoint function is called. This starts by preparing a local structure containing our registration info (like our index into the table, the base address of the new driver being loaded, and the offset from the driver - via the `.shsept` entry for this target function - to our function).

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-38.png" alt="">

This information is passed to `securekernel!DpxRegisterUnregisterEndpointFunction` - which actually _writes_ the target function to-be-called when an endpoint function is called to the table at the appropriate index (and if the function is successful, it allocates the node for the AVL tree)

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-39.png" alt="">

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-40.png" alt="">

`securekernel!DpxRegisterUnregisterEndpointFunction` simply inserts the address of our function from the `.shsept` section (via the offset provided) _by_ the new driver, but for _insertion_ into the base driver.

After this has been achieved, a call to `securekernel!RtlAvlInsertNodeEx` occurs to insert the endpoint's information into the AVL tree (which, as mentioned, is primarily used to track the offset into the Driver Proxy Table)

```c
RtlAvlInsertNodeEx(driverProxyInfo + 0x28, parent, insertToRight, driverProxyInfoNode);
```

`securekernel!SkmiPopulateUnpopulateDriverProxyEndpointInfo` effectively performs this routine for all of our Driver Hot-Swap endpoints.

At this point everything is ready to go. We have mapped additional memory to the Driver Proxy Table to incorporate all of the new driver's endpoint information, and it is all present in the base driver's table now. The last step is to actually perform the _swap_ operation (which has an associated Secure Call, but the indication is that V2 allows this to be done automatically when the new driver is loaded, as we will see).

The swap is the operation which actually points every endpoint in the base driver's Driver Proxy Table to the _new_ driver's functions (global data is handled by Hot Patch, as mentioned). This begins with a "prepare swap" operation. The main purpose here is to let HyperGuard know in advance that we are going to be modifying the table (to swap everything over).

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-41.png" alt="">

After the preparation has succeeded, `securekernel!SkmiCommitDriverProxyEndpointIndexSwap` is called.

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-42.png" alt="">

This function is the most important of the functions, because it is responsible for performing the actual swap. The Driver Proxy Table itself contains an `Index` field. When a new driver is loaded, as we saw, all of the new endpoint information is loaded into the base driver's Driver Proxy Table. `securekernel!SkmiCommitDriverProxyEndpointIndexSwap` is responsible for updating the `Index` field - which denotes which of the two target functions in _every_ entry should be used (the new or the old). This is how the swap occurs to the new driver, and now we understand a bit better how Driver Hot-Swap works!

<img src="{{ site.url }}{{ site.baseurl }}/images/driver-hot-swap-43.png" alt="">

Conclusion
---
Driver Hot-Swap, as mentioned, is _not_ yet available in Windows (or at least the Surface Pro machine this was tested on). Hopefully this feature becomes available in the future - and it would be amazing if third-parties could also leverage this technology (although this is unlikely). Currently Driver Hot-Swap is mainly used for Azure Host OS.

For your convenience I have added all of my tooling and examples to my GitHub here: https://github.com/connormcgarr/DriverHotSwap_Example.

Also, as mentioned, if this feature ever becomes available in a Windows build I will be sure to either update this post or make a new one with all of the information which we can glean from dynamic analysis.

I had an awesome time writing this blog post, and I hope you enjoyed it! As always, please feel free to reach out with suggestions, improvements, questions, or other information.