'use strict';
// Semantic native literals resolve from the current separate constant units.
const {ReadContractFile}=require("../fixtures/source/spacex.native-string-contract");
const test=require('node:test'),assert=require('node:assert/strict');
const path=require('node:path');
const native=path.resolve(__dirname,'../../../Desktop');
const read=p=>ReadContractFile(path.join(native,p),'utf8').replace(/^\uFEFF/,'').replace(/\r\n/g,'\n');
const renderer=read('SpaceX.Source/SpaceX.Overlay/SpaceX.Overlay.Renderer.pas');
const bridge=read('SpaceX.ImGui/SpaceX.Bridge/SpaceX.Core/SpaceX.game_imgui_bridge.cpp');
const wrapper=read('SpaceX.Source/SpaceX.Overlay/SpaceX.Overlay.ImGui.pas');
const state=read('SpaceX.ImGui/SpaceX.Bridge/SpaceX.Core/SpaceX.game_imgui_text_input.h');
function section(source,startMarker,endMarker){
  const start=source.indexOf(startMarker);
  assert(start>=0,startMarker);
  const end=source.indexOf(endMarker,start+startMarker.length);
  assert(end>start,endMarker);
  return source.slice(start,end);
}

test('The O host uses no persistent editor or legacy text callbacks',()=>{
  assert.doesNotMatch(renderer,/ImGuiTextInput(?!Utf16)|SyncTextInput|NotifyTextInput|FTextInputActive|FOnTextInput/);
  assert.match(bridge,/SpaceXTextInput\* text_input/);
  const create=section(bridge,'static int32_t game_create(','extern "C" int32_t GAME_IMGUI_CALL game_imgui_create(');
  assert(!create.includes('sizeof(SpaceXTextInput)'),'display-only creation must not allocate input state');
});

test('O forwards the vertical wheel and limits character input to command practice',()=>{
  const handler=section(renderer,'function TOverlayWindow.Handle(','function TOverlayWindow.AuthorityValid:');
  const wheel=section(handler,'    WM_MOUSEWHEEL:\n','    WM_CHAR:\n');
  assert.match(wheel,/FSessionPaused or FMinimized or FDragging or\s*not FWindowShown or not AuthorityValid/);
  assert.match(wheel,/if SurfaceHit\(X, Y\) then\s*begin\s*ImGuiMousePos\(FContext, X, Y\);\s*ImGuiMouseWheel\(FContext, 0, SmallInt\(HIWORD\(WParam\)\) \/ WHEEL_DELTA\);/);
  assert.match(handler,/WM_CHAR:\n\s*begin\s*if \(FContext <> nil\) and FWindowShown and not FMinimized and\s*not FSessionPaused and AuthorityValid then\s*ImGuiTextInputUtf16\(FContext, Cardinal\(WParam\)\);\s*Exit;/);
  assert.match(handler,/WM_MOUSEHWHEEL, WM_IME_STARTCOMPOSITION, WM_IME_COMPOSITION,\s*WM_IME_ENDCOMPOSITION, WM_IME_CHAR: Exit\(0\);/);
  const utf16=section(bridge,'extern "C" int32_t GAME_IMGUI_CALL game_imgui_text_input_utf16_v1(',
    'extern "C" int32_t GAME_IMGUI_CALL game_imgui_text_input_read_v1(');
  assert.match(utf16,/if\(c&&c->overlay_tutorial_open\)/);
  assert.match(utf16,/!c->input_focused\|\|c->overlay_tutorial_elapsed>0.f\|\|!game_input_ready\(c\)/);
  assert.match(utf16,/unit>=32&&unit<=126&&length<sizeof\(c->overlay_tutorial_input\)-1/);
  assert.match(handler,/WM_KEYDOWN:\s*begin\s*if FSessionPaused or not AuthorityValid then Exit;\s*if WParam = VK_ESCAPE then/);
  assert.match(handler,/if ThemePickerOpen then ImGuiKey\(FContext, VK_ESCAPE, True\)\s*else RequestUserClose;/);
  assert.match(handler,/VK_TAB, VK_RETURN, VK_SPACE, VK_LEFT, VK_RIGHT, VK_UP, VK_DOWN, VK_SHIFT:\s*ImGuiKey\(FContext, Integer\(WParam\), True\);/);
  assert.match(handler,/WM_KEYUP:[\s\S]*?VK_ESCAPE, VK_TAB, VK_RETURN, VK_SPACE, VK_LEFT, VK_RIGHT, VK_UP, VK_DOWN, VK_SHIFT:\s*ImGuiKey\(FContext, Integer\(WParam\), False\);/);
  assert.doesNotMatch(renderer,/ImmGetCompositionString|SetWindowsHook|GetAsyncKeyState|GetKeyboardState/);
});

test('Command practice admits only three fixed host actions and a separate local preview',()=>{
  const scene=read('SpaceX.ImGui/SpaceX.Bridge/SpaceX.Core/SpaceX.game_imgui_scene.h');
  const tutorial=read('SpaceX.ImGui/SpaceX.Bridge/SpaceX.Core/SpaceX.game_imgui_tutorial.h');
  const workspace=section(scene,'static int spacex_overlay_workspace(','static int32_t spacex_scene_frame(');
  assert.match(workspace,/if\(c->overlay_tutorial_open\)return spacex_workspace_tutorial\(v,driver_state,driver_error,\s*\(flags&SpaceXTutorialDriverGeneration\)!=0\);/);
  assert.match(workspace,/if\(tutorial_opened\)\{\s*spacex_workspace_open_tutorial\(c\);\s*spacex_workspace_tutorial\(v,SpaceXTutorialDriverNoResult,0,false\);\s*return 0;\s*\}/);
  assert.match(tutorial,/license_hit_reset\(c,SpaceXOverlayDismissHit\)/);
  assert.match(tutorial,/strcmp\(command,"-map"\)==0\)\s*c->overlay_tutorial_elapsed=ImGui::GetIO\(\).DeltaTime;/);
  assert.match(tutorial,/strcmp\(command,"help"\)==0/);
  assert.match(tutorial,/"UI simulation"/);
  const action=section(tutorial,'static int spacex_workspace_driver_action(','static void spacex_workspace_clear_tutorial(');
  assert.match(action,/strcmp\(command,"status"\)==0\)return SpaceXTutorialDriverStatusAction;/);
  assert.match(action,/strcmp\(command,"load"\)==0\)return SpaceXTutorialDriverLoadAction;/);
  assert.match(action,/strcmp\(command,"unload"\)==0\)return SpaceXTutorialDriverUnloadAction;/);
  assert.match(action,/return 0;/);
  assert.match(tutorial,/Waiting for Windows/);
  assert.match(tutorial,/overlay_tutorial_driver_generation==driver_generation/);
  assert.match(tutorial,/overlay_tutorial_driver_generation=!driver_generation/);
  assert.match(scene,/if\(workspace&&driver_state==SpaceXTutorialDriverError\)\{\s*driver_error=static_cast<uint32_t>\(phase\);\s*phase=0;/);
  assert.match(scene,/phase!=0\|\|driver_state>SpaceXTutorialDriverAccepted/);
  assert.doesNotMatch(tutorial,/CreateProcess|LoadLibrary|ShellExecute|DeviceIoControl|system\(|exec\(|Clipboard|SpaceXOverlayUsageAction/);
});

test('Focus loss retires owned input and the explicit native editor still wipes its backing storage',()=>{
  const loss=section(renderer,'    WM_KILLFOCUS:','    WM_ACTIVATE:');
  assert.match(loss,/CancelInteraction;[\s\S]*ImGuiFocus\(FContext, False\);/);
  const cancel=section(renderer,'procedure TOverlayWindow.CancelInteraction;','procedure TOverlayWindow.PointerDown(');
  assert.match(cancel,/FDragging := False;[\s\S]*ImGuiClearInput\(FContext\);[\s\S]*ReleaseOwnCapture;/);
  assert.match(bridge,/game_destroy_context[\s\S]*?spacex_text_wipe\(c->text_input,sizeof\(\*c->text_input\)\)/);
  assert.match(state,/volatile unsigned char\*/);
  assert.match(wrapper,/finally\s*FillChar\(Bytes, SizeOf\(Bytes\), 0\)/);
});

test('Bounded UTF8, UTF16 and glyph admission remain available through the separate native ABI',()=>{
  assert.match(state,/SpaceXTextBytes = 512/);
  assert.match(state,/s->high_surrogate=0/);
  assert.match(state,/cp>0x10FFFF/);
  assert.match(state,/cp>=0xD800 && cp<=0xDFFF/);
  assert.match(bridge,/count\+c->extra_glyph_count>=128/);
  assert.match(bridge,/Flags\|=ImFontFlags_NoLoadGlyphs/);
  assert.match(wrapper,/game_imgui_text_input_version <> 1/);
  assert.match(read('SpaceX.ImGui/SpaceX.Build/SpaceX.Audit-Object.ps1'),/all \{0\} C ABI entries[^\n]+ -f \$required\.Count/);
});

test('The Windows probe tests callback isolation for Latin and Korean input on a licensed O window',()=>{
  const probe=read('SpaceX.Tests/SpaceX.Overlay/SpaceX.OverlayEnvironmentProbe.dpr');
  const contract=section(probe,'procedure Contract;','procedure Run;');
  for(const finding of [
    "SendMessage(W,WM_CHAR,Ord('x'),0);",
    'SendMessage(W,WM_IME_CHAR,$AE00,0);',
    'SendMessage(W,WM_IME_STARTCOMPOSITION,0,0);',
    'SendMessage(W,WM_IME_COMPOSITION,0,0);',
    'SendMessage(W,WM_IME_ENDCOMPOSITION,0,0);',
    'Require((TextCallbackCalls=0) and (InputActivationReads=0),',
    'Require((S.LicensedCard=5) and (S.ScenePhase=0) and (ProductStartCalls=0) and',
  ]) assert(contract.includes(finding),finding);
});
