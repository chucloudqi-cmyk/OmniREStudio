'use strict';

// OmniRE Studio WS2 L3: non-invasive Direct2D pipeline tracer via Frida Interceptor.
// Hooks d2d1.dll!D2D1CreateFactory / D2D1CreateDevice / D2D1CreateDeviceContext, walks
// ID2D1Factory / ID2D1Device vtables to discover render targets, and hooks the
// ID2D1RenderTarget / ID2D1DeviceContext vtable slots for real Direct2D events.
// This tracer only records Direct2D calls; nothing here is inferred from D3D11.

var ptrSize = Process.pointerSize;
var state = {
  startMs: Date.now(),
  seq: 0,
  frame: 0,
  hooked: {},
  hookedFunctions: [],
  events: [],
  errors: [],
  factoryHooked: {},
  deviceHooked: {},
  targetsHooked: {},
  brushes: {},
  factory: null,
  device: null,
  renderTarget: null,
  renderTargets: [],
  counts: { BeginDraw: 0, EndDraw: 0, Clear: 0, FillRectangle: 0, DrawRectangle: 0, FillEllipse: 0, DrawBitmap: 0, CreateSolidColorBrush: 0 }
};

function hex(p) {
  try { return (!p || p.isNull()) ? '0x0' : p.toString(); } catch (e) { return '0x0'; }
}

function readColor(p) {
  try {
    if (!p || p.isNull()) return null;
    return { r: p.readFloat(), g: p.add(4).readFloat(), b: p.add(8).readFloat(), a: p.add(12).readFloat() };
  } catch (e) { return null; }
}

function readRect(p) {
  try {
    if (!p || p.isNull()) return null;
    return { left: p.readFloat(), top: p.add(4).readFloat(), right: p.add(8).readFloat(), bottom: p.add(12).readFloat() };
  } catch (e) { return null; }
}

function readPoint(p) {
  try {
    if (!p || p.isNull()) return null;
    return { x: p.readFloat(), y: p.add(4).readFloat() };
  } catch (e) { return null; }
}

function readEllipse(p) {
  try {
    if (!p || p.isNull()) return null;
    return { center: { x: p.readFloat(), y: p.add(4).readFloat() }, radiusX: p.add(8).readFloat(), radiusY: p.add(12).readFloat() };
  } catch (e) { return null; }
}

function readMatrix(p) {
  try {
    if (!p || p.isNull()) return null;
    var out = [];
    for (var i = 0; i < 6; i++) out.push(p.add(i * 4).readFloat());
    return out;
  } catch (e) { return null; }
}

function readU64Nullable(p) {
  try { if (!p || p.isNull()) return null; return p.readU64().toString(); } catch (e) { return null; }
}

function readRenderTargetProps(p) {
  try {
    if (!p || p.isNull()) return null;
    return {
      type: p.readInt(),
      format: p.add(4).readInt(),
      alphaMode: p.add(8).readInt(),
      dpiX: p.add(12).readFloat(),
      dpiY: p.add(16).readFloat(),
      usage: p.add(20).readInt(),
      minLevel: p.add(24).readInt()
    };
  } catch (e) { state.errors.push('readRenderTargetProps: ' + e); return null; }
}

function readHwndProps(p) {
  try {
    if (!p || p.isNull()) return null;
    return {
      hwnd: hex(p.readPointer()),
      width: p.add(8).readU32(),
      height: p.add(12).readU32(),
      presentOptions: p.add(16).readInt()
    };
  } catch (e) { state.errors.push('readHwndProps: ' + e); return null; }
}

function lookupBrush(p) {
  try { return state.brushes[p.toString()] || null; } catch (e) { return null; }
}

function emit(ev, ctx) {
  try {
    state.seq += 1;
    ev.sequence = state.seq;
    ev.frameIndex = state.frame;
    ev.threadId = (ctx && ctx.threadId) ? ctx.threadId : (typeof Process.getCurrentThreadId === 'function' ? Process.getCurrentThreadId() : 0);
    ev.elapsedMs = Math.round(Date.now() - state.startMs);
    if (ev.event && state.counts.hasOwnProperty(ev.event)) state.counts[ev.event] += 1;
    state.events.push(ev);
    send({ type: 'trace-event', event: ev });
  } catch (e) { state.errors.push('emit: ' + e); }
}

function findExport(modName, fn) {
  try {
    var want = modName.toLowerCase();
    var ms = Process.enumerateModules();
    for (var i = 0; i < ms.length; i++) {
      var m = ms[i];
      var n = m.name.toLowerCase();
      if (n === want || n === want + '.dll') {
        try { if (m.getExportByName) { var p = m.getExportByName(fn); if (p) return p; } } catch (e) {}
        try { if (m.findExportByName) { var q = m.findExportByName(fn); if (q) return q; } } catch (e) {}
      }
    }
  } catch (e) {}
  try { if (Module.getGlobalExportByName) { var g = Module.getGlobalExportByName(fn); if (g) return g; } } catch (e) {}
  return null;
}

function hookVtableSlot(vtable, slot, name, handlers) {
  try {
    if (!vtable || vtable.isNull()) return false;
    var fn = vtable.add(slot * ptrSize).readPointer();
    if (fn.isNull()) return false;
    var key = fn.toString();
    if (state.hooked[key]) return true;
    Interceptor.attach(fn, handlers);
    state.hooked[key] = name;
    state.hookedFunctions.push(name);
    return true;
  } catch (e) {
    state.errors.push('attach ' + name + ': ' + e);
    return false;
  }
}

function registerTarget(kind, rt, info) {
  var key = hex(rt);
  var entry = { kind: kind, pointer: key };
  state.renderTargets.push(entry);
  if (!state.renderTarget) {
    state.renderTarget = {
      kind: kind,
      pointer: key,
      hwnd: (info && info.hwnd !== undefined && info.hwnd !== null) ? info.hwnd : null,
      width: (info && info.width !== undefined && info.width !== null) ? info.width : null,
      height: (info && info.height !== undefined && info.height !== null) ? info.height : null,
      pixelFormat: (info && info.pixelFormat !== undefined && info.pixelFormat !== null) ? info.pixelFormat : null,
      alphaMode: (info && info.alphaMode !== undefined && info.alphaMode !== null) ? info.alphaMode : null,
      dpiX: (info && info.dpiX !== undefined && info.dpiX !== null) ? info.dpiX : null,
      dpiY: (info && info.dpiY !== undefined && info.dpiY !== null) ? info.dpiY : null
    };
  }
  try { send({ type: 'target', renderTarget: state.renderTarget, renderTargets: state.renderTargets.slice() }); } catch (e) {}
}

// ID2D1RenderTarget vtable slots (verified against windows-rs ID2D1RenderTarget_Vtbl):
// 8 CreateSolidColorBrush, 16 DrawRectangle, 17 FillRectangle, 21 FillEllipse,
// 26 DrawBitmap, 30 SetTransform, 42 Flush, 47 Clear, 48 BeginDraw, 49 EndDraw.
// ID2D1DeviceContext inherits the same 0..56 slots and adds 74 SetTarget, 75 GetTarget,
// 80 SetUnitMode, 83 DrawImage.
function installRenderTargetHooks(rt, kind) {
  try {
    if (!rt || rt.isNull()) return;
    var rtKey = rt.toString();
    if (state.targetsHooked[rtKey]) return;
    state.targetsHooked[rtKey] = kind;
    var vtable = rt.readPointer();

    hookVtableSlot(vtable, 48, 'ID2D1RenderTarget::BeginDraw', {
      onEnter: function (args) {
        emit({ event: 'BeginDraw', renderTarget: hex(args[0]), renderTargetKind: kind }, this);
      }
    });

    hookVtableSlot(vtable, 49, 'ID2D1RenderTarget::EndDraw', {
      onEnter: function (args) {
        this.rt = args[0];
        this.tag1 = args[1];
        this.tag2 = args[2];
      },
      onLeave: function (retval) {
        emit({
          event: 'EndDraw',
          renderTarget: hex(this.rt),
          renderTargetKind: kind,
          hr: retval.toInt32(),
          tag1: readU64Nullable(this.tag1),
          tag2: readU64Nullable(this.tag2)
        }, this);
        state.frame += 1;
      }
    });

    hookVtableSlot(vtable, 47, 'ID2D1RenderTarget::Clear', {
      onEnter: function (args) {
        emit({ event: 'Clear', renderTarget: hex(args[0]), renderTargetKind: kind, color: readColor(args[1]) }, this);
      }
    });

    hookVtableSlot(vtable, 17, 'ID2D1RenderTarget::FillRectangle', {
      onEnter: function (args) {
        emit({
          event: 'FillRectangle',
          renderTarget: hex(args[0]),
          renderTargetKind: kind,
          rect: readRect(args[1]),
          brush: hex(args[2]),
          brushColor: lookupBrush(args[2])
        }, this);
      }
    });

    hookVtableSlot(vtable, 16, 'ID2D1RenderTarget::DrawRectangle', {
      onEnter: function (args) {
        emit({
          event: 'DrawRectangle',
          renderTarget: hex(args[0]),
          renderTargetKind: kind,
          rect: readRect(args[1]),
          brush: hex(args[2]),
          brushColor: lookupBrush(args[2])
        }, this);
      }
    });

    hookVtableSlot(vtable, 21, 'ID2D1RenderTarget::FillEllipse', {
      onEnter: function (args) {
        emit({
          event: 'FillEllipse',
          renderTarget: hex(args[0]),
          renderTargetKind: kind,
          ellipse: readEllipse(args[1]),
          brush: hex(args[2]),
          brushColor: lookupBrush(args[2])
        }, this);
      }
    });

    hookVtableSlot(vtable, 26, 'ID2D1RenderTarget::DrawBitmap', {
      onEnter: function (args) {
        emit({
          event: 'DrawBitmap',
          renderTarget: hex(args[0]),
          renderTargetKind: kind,
          bitmap: hex(args[1]),
          destinationRectangle: readRect(args[2])
        }, this);
      }
    });

    hookVtableSlot(vtable, 8, 'ID2D1RenderTarget::CreateSolidColorBrush', {
      onEnter: function (args) {
        this.rt = args[0];
        this.color = readColor(args[1]);
        this.ppBrush = args[3];
      },
      onLeave: function (retval) {
        var hr = retval.toInt32();
        var b = (!this.ppBrush || this.ppBrush.isNull()) ? null : this.ppBrush.readPointer();
        var bp = b ? hex(b) : '0x0';
        if (hr === 0 && b && !b.isNull() && this.color) state.brushes[b.toString()] = this.color;
        emit({
          event: 'CreateSolidColorBrush',
          renderTarget: hex(this.rt),
          renderTargetKind: kind,
          color: this.color,
          brush: bp,
          hr: hr
        }, this);
      }
    });

    hookVtableSlot(vtable, 30, 'ID2D1RenderTarget::SetTransform', {
      onEnter: function (args) {
        emit({ event: 'SetTransform', renderTarget: hex(args[0]), renderTargetKind: kind, matrix: readMatrix(args[1]) }, this);
      }
    });

    hookVtableSlot(vtable, 42, 'ID2D1RenderTarget::Flush', {
      onEnter: function (args) { this.rt = args[0]; this.tag1 = args[1]; this.tag2 = args[2]; },
      onLeave: function (retval) {
        emit({ event: 'Flush', renderTarget: hex(this.rt), renderTargetKind: kind, hr: retval.toInt32(), tag1: readU64Nullable(this.tag1), tag2: readU64Nullable(this.tag2) }, this);
      }
    });

    if (kind === 'ID2D1DeviceContext') {
      hookVtableSlot(vtable, 74, 'ID2D1DeviceContext::SetTarget', {
        onEnter: function (args) {
          emit({ event: 'SetTarget', renderTarget: hex(args[0]), image: hex(args[1]) }, this);
        }
      });
      hookVtableSlot(vtable, 75, 'ID2D1DeviceContext::GetTarget', {
        onEnter: function (args) { this.pp = args[1]; },
        onLeave: function (retval) {
          var img = (this.pp && !this.pp.isNull()) ? hex(this.pp.readPointer()) : '0x0';
          emit({ event: 'GetTarget', image: img, hr: retval.toInt32() }, this);
        }
      });
      hookVtableSlot(vtable, 80, 'ID2D1DeviceContext::SetUnitMode', {
        onEnter: function (args) {
          emit({ event: 'SetUnitMode', unitMode: args[1].toInt32() }, this);
        }
      });
      hookVtableSlot(vtable, 83, 'ID2D1DeviceContext::DrawImage', {
        onEnter: function (args) {
          emit({
            event: 'DrawImage',
            renderTarget: hex(args[0]),
            image: hex(args[1]),
            targetOffset: readPoint(args[2]),
            imageRectangle: readRect(args[3])
          }, this);
        }
      });
    }

    try { send({ type: 'hooks', hookedFunctions: state.hookedFunctions.slice() }); } catch (e) {}
  } catch (e) { state.errors.push('installRenderTargetHooks: ' + e); }
}

function hookFactoryCreator(vtable, slot, name, propsArg, outArg, kind) {
  hookVtableSlot(vtable, slot, name, {
    onEnter: function (args) {
      this.pp = args[outArg];
      this.props = readRenderTargetProps(args[propsArg]);
    },
    onLeave: function (retval) {
      var hr = retval.toInt32();
      var rt = (!this.pp || this.pp.isNull()) ? null : this.pp.readPointer();
      var ev = {
        event: name,
        renderTargetKind: kind,
        hr: hr,
        renderTarget: rt ? hex(rt) : '0x0',
        pixelFormat: this.props ? this.props.format : null,
        alphaMode: this.props ? this.props.alphaMode : null,
        dpiX: this.props ? this.props.dpiX : null,
        dpiY: this.props ? this.props.dpiY : null
      };
      emit(ev, this);
      if (hr === 0 && rt && !rt.isNull()) {
        registerTarget(kind, rt, ev);
        installRenderTargetHooks(rt, kind);
      }
    }
  });
}

function installFactoryHooks(factory) {
  try {
    if (!factory || factory.isNull()) return;
    var key = factory.toString();
    if (state.factoryHooked[key]) return;
    state.factoryHooked[key] = true;
    var vtable = factory.readPointer();

    // ID2D1Factory::CreateHwndRenderTarget (slot 14): args[1]=rtProps, args[2]=hwndProps, args[3]=ppTarget.
    hookVtableSlot(vtable, 14, 'ID2D1Factory::CreateHwndRenderTarget', {
      onEnter: function (args) {
        this.pp = args[3];
        this.props = readRenderTargetProps(args[1]);
        this.hwndProps = readHwndProps(args[2]);
      },
      onLeave: function (retval) {
        var hr = retval.toInt32();
        var rt = (!this.pp || this.pp.isNull()) ? null : this.pp.readPointer();
        var ev = {
          event: 'ID2D1Factory::CreateHwndRenderTarget',
          renderTargetKind: 'ID2D1HwndRenderTarget',
          hr: hr,
          renderTarget: rt ? hex(rt) : '0x0',
          pixelFormat: this.props ? this.props.format : null,
          alphaMode: this.props ? this.props.alphaMode : null,
          dpiX: this.props ? this.props.dpiX : null,
          dpiY: this.props ? this.props.dpiY : null
        };
        if (this.hwndProps) {
          ev.width = this.hwndProps.width;
          ev.height = this.hwndProps.height;
          ev.hwnd = this.hwndProps.hwnd;
          ev.presentOptions = this.hwndProps.presentOptions;
        }
        emit(ev, this);
        if (hr === 0 && rt && !rt.isNull()) {
          registerTarget('ID2D1HwndRenderTarget', rt, ev);
          installRenderTargetHooks(rt, 'ID2D1HwndRenderTarget');
        }
      }
    });

    // ID2D1Factory::CreateWicBitmapRenderTarget (slot 13): args[2]=rtProps, args[3]=ppTarget.
    hookFactoryCreator(vtable, 13, 'ID2D1Factory::CreateWicBitmapRenderTarget', 2, 3, 'ID2D1RenderTarget');
    // ID2D1Factory::CreateDxgiSurfaceRenderTarget (slot 15): args[2]=rtProps, args[3]=ppTarget.
    hookFactoryCreator(vtable, 15, 'ID2D1Factory::CreateDxgiSurfaceRenderTarget', 2, 3, 'ID2D1RenderTarget');
    // ID2D1Factory::CreateDCRenderTarget (slot 16): args[1]=rtProps, args[2]=ppTarget.
    hookFactoryCreator(vtable, 16, 'ID2D1Factory::CreateDCRenderTarget', 1, 2, 'ID2D1DCRenderTarget');

    try { send({ type: 'hooks', hookedFunctions: state.hookedFunctions.slice() }); } catch (e) {}
  } catch (e) { state.errors.push('installFactoryHooks: ' + e); }
}

function installDeviceHooks(device) {
  try {
    if (!device || device.isNull()) return;
    var key = device.toString();
    if (state.deviceHooked[key]) return;
    state.deviceHooked[key] = true;
    var vtable = device.readPointer();
    // ID2D1Device::CreateDeviceContext (slot 4): args[1]=options, args[2]=ppDeviceContext.
    hookVtableSlot(vtable, 4, 'ID2D1Device::CreateDeviceContext', {
      onEnter: function (args) {
        this.options = args[1].toInt32();
        this.pp = args[2];
      },
      onLeave: function (retval) {
        var hr = retval.toInt32();
        var ctx = (!this.pp || this.pp.isNull()) ? null : this.pp.readPointer();
        emit({ event: 'ID2D1Device::CreateDeviceContext', renderTargetKind: 'ID2D1DeviceContext', hr: hr, renderTarget: ctx ? hex(ctx) : '0x0', options: this.options }, this);
        if (hr === 0 && ctx && !ctx.isNull()) {
          registerTarget('ID2D1DeviceContext', ctx, {});
          installRenderTargetHooks(ctx, 'ID2D1DeviceContext');
        }
      }
    });
    try { send({ type: 'hooks', hookedFunctions: state.hookedFunctions.slice() }); } catch (e) {}
  } catch (e) { state.errors.push('installDeviceHooks: ' + e); }
}

function hookExport(exportName, hookedName, argMapper, onResult) {
  var addr = findExport('d2d1.dll', exportName);
  if (!addr) return false;
  try {
    Interceptor.attach(addr, {
      onEnter: function (args) { argMapper.call(this, args); },
      onLeave: function (retval) { try { onResult.call(this, retval); } catch (e) { state.errors.push(hookedName + ' onLeave: ' + e); } }
    });
    state.hookedFunctions.push('d2d1.dll!' + exportName);
    return true;
  } catch (e) { state.errors.push('attach ' + hookedName + ': ' + e); return false; }
}

function hookD2DExports() {
  var found = 0;
  // D2D1CreateFactory(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS*, void** ppIFactory)
  if (hookExport('D2D1CreateFactory', 'D2D1CreateFactory', function (args) {
    this.factoryType = args[0].toInt32();
    this.pp = args[3];
  }, function (retval) {
    var hr = retval.toInt32();
    var fac = (!this.pp || this.pp.isNull()) ? null : this.pp.readPointer();
    state.factory = { pointer: fac ? hex(fac) : '0x0', factoryType: this.factoryType };
    emit({ event: 'D2D1CreateFactory', factory: state.factory.pointer, factoryType: this.factoryType, hr: hr }, this);
    if (hr === 0 && fac && !fac.isNull()) installFactoryHooks(fac);
  })) found += 1;

  // D2D1CreateDevice(IDXGIDevice*, const D2D1_CREATION_PROPERTIES*, ID2D1Device** ppDevice)
  if (hookExport('D2D1CreateDevice', 'D2D1CreateDevice', function (args) {
    this.pp = args[2];
  }, function (retval) {
    var hr = retval.toInt32();
    var dev = (!this.pp || this.pp.isNull()) ? null : this.pp.readPointer();
    state.device = { pointer: dev ? hex(dev) : '0x0' };
    emit({ event: 'D2D1CreateDevice', device: state.device.pointer, hr: hr }, this);
    if (hr === 0 && dev && !dev.isNull()) installDeviceHooks(dev);
  })) found += 1;

  // D2D1CreateDeviceContext(IDXGISurface*, const D2D1_CREATION_PROPERTIES*, ID2D1DeviceContext** ppDeviceContext)
  if (hookExport('D2D1CreateDeviceContext', 'D2D1CreateDeviceContext', function (args) {
    this.pp = args[2];
  }, function (retval) {
    var hr = retval.toInt32();
    var ctx = (!this.pp || this.pp.isNull()) ? null : this.pp.readPointer();
    emit({ event: 'D2D1CreateDeviceContext', renderTargetKind: 'ID2D1DeviceContext', hr: hr, renderTarget: ctx ? hex(ctx) : '0x0' }, this);
    if (hr === 0 && ctx && !ctx.isNull()) {
      registerTarget('ID2D1DeviceContext', ctx, {});
      installRenderTargetHooks(ctx, 'ID2D1DeviceContext');
    }
  })) found += 1;

  return found;
}

function attachAll() {
  try {
    if (!findExport('d2d1.dll', 'D2D1CreateFactory') && Module.load) {
      try { Module.load('d2d1.dll'); } catch (e) { state.errors.push('Module.load d2d1.dll: ' + e); }
    }
    return hookD2DExports() > 0;
  } catch (e) { state.errors.push('attachAll: ' + e); return false; }
}

var attached = attachAll();
send({
  type: 'ready',
  platform: Process.platform,
  arch: Process.arch,
  pid: Process.id,
  d2d1Found: attached,
  hookedFunctions: state.hookedFunctions.slice(),
  error: attached ? null : 'd2d1.dll!D2D1CreateFactory export not found'
});
