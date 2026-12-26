// Capability probe only: no game binary, replacement renderer or parity claim.
#define DIRECTDRAW_VERSION 0x0700
#define DIRECT3D_VERSION 0x0700
#include <windows.h>
#include <ddraw.h>
#include <d3d.h>
#include <cstdio>
#include <wrl/client.h>
using Microsoft::WRL::ComPtr;
static int fail(const char* stage, HRESULT hr){
    std::printf("D3D7 unavailable: %s (0x%08lX)\n",stage,(unsigned long)hr);return 1;
}
int main(){
    ComPtr<IDirectDraw7> dd;
    HRESULT hr=DirectDrawCreateEx(nullptr,reinterpret_cast<void**>(dd.GetAddressOf()),IID_IDirectDraw7,nullptr);
    if(FAILED(hr))return fail("DirectDrawCreateEx",hr);
    hr=dd->SetCooperativeLevel(nullptr,DDSCL_NORMAL);
    if(FAILED(hr))return fail("cooperative level",hr);
    ComPtr<IDirect3D7> d3d;
    hr=dd->QueryInterface(IID_IDirect3D7,reinterpret_cast<void**>(d3d.GetAddressOf()));
    if(FAILED(hr))return fail("Direct3D7",hr);
    for(int pass=0;pass<2;pass++){
        DDSURFACEDESC2 d={};d.dwSize=sizeof(d);
        d.dwFlags=DDSD_CAPS|DDSD_WIDTH|DDSD_HEIGHT;d.dwWidth=640;d.dwHeight=480;
        d.ddsCaps.dwCaps=DDSCAPS_OFFSCREENPLAIN|DDSCAPS_3DDEVICE|(pass?DDSCAPS_SYSTEMMEMORY:DDSCAPS_VIDEOMEMORY);
        ComPtr<IDirectDrawSurface7> target;
        hr=dd->CreateSurface(&d,&target,nullptr);
        if(FAILED(hr)){fail(pass?"RGB surface":"HAL surface",hr);continue;}
        ComPtr<IDirect3DDevice7> device;
        hr=d3d->CreateDevice(pass?IID_IDirect3DRGBDevice:IID_IDirect3DHALDevice,target.Get(),&device);
        if(FAILED(hr)||!device){fail(pass?"RGB device":"HAL device",hr);continue;}
        hr=device->Clear(0,nullptr,D3DCLEAR_TARGET,0xff123456,1.f,0);
        if(FAILED(hr)){fail("clear",hr);continue;}
        std::printf("D3D7 %s device and clear succeeded. Not an original-game test.\n",pass?"RGB":"HAL");return 0;
    }
    return 1;
}
