'use strict';

// OmniRE Studio WS2 L2: non-invasive D3D11/DXGI pipeline tracer via Frida Interceptor.
// Hooks D3D11CreateDeviceAndSwapChain / D3D11CreateDevice, then walks COM vtables to
// observe Present, ClearRenderTargetView, Draw*, pipeline state bindings and shader creation.

var ptrSize = Process.pointerSize;
var state = {
  startMs: Date.now(),
  seq: 0,
  frame: 0,
  hooked: {},
  hookedFunctions: [],
  events: [],
  errors: [],
  swapchainDesc: null,
  deviceInfo: null,
  shaders: {},
  shaderSeq: 0,
  currentVS: null,
  currentPS: null,
  currentTopology: null,
  currentRtv: null,
  currentVertexBuffer: null,
  currentIndexBuffer: null,
  currentInputLayout: null,
  viewport: null,
  d3d11DeviceHooked: false,
  d3d11ContextHooked: false,
  d3d11SwapHook: false
};

function emit(ev, ctx) {
  try {
    state.seq += 1;
    ev.sequence = state.seq;
    ev.frameIndex = state.frame;
    ev.threadId = (ctx && ctx.threadId) ? ctx.threadId : (typeof Process.getCurrentThreadId === 'function' ? Process.getCurrentThreadId() : 0);
    ev.elapsedMs = Math.round(Date.now() - state.startMs);
    state.events.push(ev);
    send({ type: 'trace-event', event: ev });
  } catch (e) { state.errors.push('emit: ' + e); }
}

function hex(p) {
  try { return p.isNull() ? '0x0' : p.toString(); } catch (e) { return '0x0'; }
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

function hookD3D11CreateDevice() {
  if (state.d3d11DeviceHooked) return;
  var addr = findExport('d3d11.dll', 'D3D11CreateDevice');
  if (!addr) return;
  state.d3d11DeviceHooked = true;
  state.hookedFunctions.push('d3d11.dll!D3D11CreateDevice');
  Interceptor.attach(addr, {
    onEnter: function (args) {
      this.driverType = args[1].toInt32();
      this.flags = args[3].toUInt32();
      this.ppDevice = args[7];
      this.pFeatureLevel = args[8];
      this.ppCtx = args[9];
    },
    onLeave: function (retval) {
      if (retval.toInt32() !== 0) return;
      try {
        var dev = this.ppDevice.isNull() ? ptr(0) : this.ppDevice.readPointer();
        var ctx = this.ppCtx.isNull() ? ptr(0) : this.ppCtx.readPointer();
        var fl = this.pFeatureLevel.isNull() ? 0 : this.pFeatureLevel.readU32();
        state.deviceInfo = { driverType: this.driverType, flags: this.flags, featureLevel: fl, hasSwapchain: false };
        emit({ event: 'D3D11CreateDevice', driverType: this.driverType, featureLevel: fl, flags: this.flags });
        if (!dev.isNull()) installDeviceHooks(dev);
        if (!ctx.isNull()) installContextHooks(ctx);
      } catch (e) { state.errors.push('D3D11CreateDevice leave: ' + e); }
    }
  });
}

function hookD3D11CreateDeviceAndSwapChain() {
  if (state.d3d11SwapHook) return false;
  var addr = findExport('d3d11.dll', 'D3D11CreateDeviceAndSwapChain');
  if (!addr) return false;
  state.d3d11SwapHook = true;
  state.hookedFunctions.push('d3d11.dll!D3D11CreateDeviceAndSwapChain');
  Interceptor.attach(addr, {
    onEnter: function (args) {
      this.driverType = args[1].toInt32();
      this.flags = args[3].toUInt32();
      this.pDesc = args[7];
      this.ppSwap = args[8];
      this.ppDevice = args[9];
      this.pFeatureLevel = args[10];
      this.ppCtx = args[11];
      try {
        if (!this.pDesc.isNull()) {
          var d = this.pDesc;
          state.swapchainDesc = {
            width: d.add(0).readU32(), height: d.add(4).readU32(), format: d.add(16).readU32(),
            sampleCount: d.add(28).readU32(), sampleQuality: d.add(32).readU32(),
            bufferUsage: d.add(36).readU32(), bufferCount: d.add(40).readU32(),
            windowed: d.add(56).readInt() !== 0, swapEffect: d.add(60).readU32(), flags: d.add(64).readU32()
          };
        }
      } catch (e) { state.errors.push('parse DXGI_SWAP_CHAIN_DESC: ' + e); }
    },
    onLeave: function (retval) {
      if (retval.toInt32() !== 0) return;
      try {
        var swap = this.ppSwap.isNull() ? ptr(0) : this.ppSwap.readPointer();
        var dev = this.ppDevice.isNull() ? ptr(0) : this.ppDevice.readPointer();
        var ctx = this.ppCtx.isNull() ? ptr(0) : this.ppCtx.readPointer();
        var fl = this.pFeatureLevel.isNull() ? 0 : this.pFeatureLevel.readU32();
        state.deviceInfo = { driverType: this.driverType, flags: this.flags, featureLevel: fl, hasSwapchain: !swap.isNull(), swapchainDesc: state.swapchainDesc };
        emit({ event: 'D3D11CreateDeviceAndSwapChain', driverType: this.driverType, featureLevel: fl, flags: this.flags, swapchain: state.swapchainDesc });
        if (!swap.isNull()) installSwapChainHooks(swap);
        if (!dev.isNull()) installDeviceHooks(dev);
        if (!ctx.isNull()) installContextHooks(ctx);
      } catch (e) { state.errors.push('D3D11CreateDeviceAndSwapChain leave: ' + e); }
    }
  });
  return true;
}

function fnv1a32(bytes) {
  var h = 0x811c9dc5;
  for (var i = 0; i < bytes.length; i++) {
    h ^= bytes[i];
    h = (h + ((h << 1) + (h << 4) + (h << 7) + (h << 8) + (h << 24))) >>> 0;
  }
  return ('00000000' + h.toString(16)).slice(-8);
}

function installDeviceHooks(device) {
  var vtable = device.readPointer();
  // ID3D11Device: CreateVertexShader slot 12, CreatePixelShader slot 15.
  function hookShaderCreator(slot, stage, name) {
    hookVtableSlot(vtable, slot, 'ID3D11Device::' + name, {
      onEnter: function (args) {
        this.bytecode = args[1];
        this.bytecodeLen = args[2].toUInt32();
        this.ppShader = args[4];
      },
      onLeave: function (retval) {
        if (retval.toInt32() !== 0) return;
        try {
          if (this.bytecode.isNull() || this.bytecodeLen <= 0 || this.bytecodeLen > 1048576) return;
          var shaderPtr = this.ppShader.isNull() ? ptr(0) : this.ppShader.readPointer();
          var buf = new Uint8Array(this.bytecode.readByteArray(this.bytecodeLen));
          var magic = '';
          if (buf.length >= 4) magic = String.fromCharCode(buf[0], buf[1], buf[2], buf[3]);
          state.shaderSeq += 1;
          var info = {
            id: stage + '_' + state.shaderSeq,
            stage: stage,
            pointer: hex(shaderPtr),
            bytecodeSize: this.bytecodeLen,
            bytecodeMagic: magic,
            bytecodeFnv1a32: '0x' + fnv1a32(buf)
          };
          state.shaders[info.id] = info;
          emit({ event: name, shader: info });
        } catch (e) { state.errors.push(name + ' leave: ' + e); }
      }
    });
  }
  hookShaderCreator(12, 'vs', 'CreateVertexShader');
  hookShaderCreator(15, 'ps', 'CreatePixelShader');
  try { send({ type: 'hooks', hookedFunctions: state.hookedFunctions.slice() }); } catch (e) {}
}

function shaderRef(stage, shaderPtr) {
  if (!shaderPtr || shaderPtr.isNull()) return null;
  var key = shaderPtr.toString();
  // Search by pointer in the shader map (kept small).
  var ids = Object.keys(state.shaders);
  for (var i = 0; i < ids.length; i++) {
    var s = state.shaders[ids[i]];
    if (s.stage === stage && s.pointer === key) return s;
  }
  return { id: null, stage: stage, pointer: key };
}

function installContextHooks(context) {
  if (state.d3d11ContextHooked) return;
  var vtable = context.readPointer();
  state.d3d11ContextHooked = true;

  // ID3D11DeviceContext vtable slots verified against Windows SDK / windows-rs ID3D11DeviceContext_Vtbl.
  hookVtableSlot(vtable, 50, 'ID3D11DeviceContext::ClearRenderTargetView', {
    onEnter: function (args) {
      var color = null;
      try {
        if (!args[2].isNull()) color = [args[2].readFloat(), args[2].add(4).readFloat(), args[2].add(8).readFloat(), args[2].add(12).readFloat()];
      } catch (e) { state.errors.push('ClearRenderTargetView color: ' + e); }
      state.currentRtv = hex(args[1]);
      emit({ event: 'ClearRenderTargetView', renderTargetView: hex(args[1]), color: color }, this);
    }
  });

  hookVtableSlot(vtable, 13, 'ID3D11DeviceContext::Draw', {
    onEnter: function (args) {
      emit({ event: 'Draw', vertexCount: args[1].toUInt32(), startVertexLocation: args[2].toUInt32(), pipeline: pipelineState() }, this);
    }
  });

  hookVtableSlot(vtable, 12, 'ID3D11DeviceContext::DrawIndexed', {
    onEnter: function (args) {
      emit({ event: 'DrawIndexed', indexCount: args[1].toUInt32(), startIndexLocation: args[2].toUInt32(), baseVertexLocation: args[3].toInt32(), pipeline: pipelineState() }, this);
    }
  });

  hookVtableSlot(vtable, 21, 'ID3D11DeviceContext::DrawInstanced', {
    onEnter: function (args) {
      emit({ event: 'DrawInstanced', vertexCountPerInstance: args[1].toUInt32(), instanceCount: args[2].toUInt32(), startVertexLocation: args[3].toUInt32(), startInstanceLocation: args[4].toUInt32(), pipeline: pipelineState() }, this);
    }
  });

  hookVtableSlot(vtable, 20, 'ID3D11DeviceContext::DrawIndexedInstanced', {
    onEnter: function (args) {
      emit({ event: 'DrawIndexedInstanced', indexCountPerInstance: args[1].toUInt32(), instanceCount: args[2].toUInt32(), startIndexLocation: args[3].toUInt32(), baseVertexLocation: args[4].toInt32(), startInstanceLocation: args[5].toUInt32(), pipeline: pipelineState() }, this);
    }
  });

  hookVtableSlot(vtable, 11, 'ID3D11DeviceContext::VSSetShader', {
    onEnter: function (args) {
      var ref = shaderRef('vs', args[1]);
      state.currentVS = ref;
      emit({ event: 'VSSetShader', shader: ref }, this);
    }
  });

  hookVtableSlot(vtable, 9, 'ID3D11DeviceContext::PSSetShader', {
    onEnter: function (args) {
      var ref = shaderRef('ps', args[1]);
      state.currentPS = ref;
      emit({ event: 'PSSetShader', shader: ref }, this);
    }
  });

  hookVtableSlot(vtable, 24, 'ID3D11DeviceContext::IASetPrimitiveTopology', {
    onEnter: function (args) {
      state.currentTopology = args[1].toUInt32();
      emit({ event: 'IASetPrimitiveTopology', topology: state.currentTopology }, this);
    }
  });

  hookVtableSlot(vtable, 33, 'ID3D11DeviceContext::OMSetRenderTargets', {
    onEnter: function (args) {
      var numViews = args[1].toUInt32();
      var rtv = '0x0';
      try { if (numViews > 0 && !args[2].isNull()) rtv = hex(args[2].readPointer()); } catch (e) { state.errors.push('OMSetRenderTargets: ' + e); }
      state.currentRtv = rtv;
      emit({ event: 'OMSetRenderTargets', numViews: numViews, renderTargetViews: numViews > 0 ? [rtv] : [] }, this);
    }
  });

  hookVtableSlot(vtable, 18, 'ID3D11DeviceContext::IASetVertexBuffers', {
    onEnter: function (args) {
      var numBuffers = args[2].toUInt32();
      var buffers = [];
      try {
        for (var i = 0; i < Math.min(numBuffers, 4) && !args[3].isNull(); i++) {
          var bp = args[3].add(i * ptrSize).readPointer();
          var stride = (!args[4].isNull()) ? args[4].add(i * 4).readU32() : null;
          buffers.push({ pointer: hex(bp), stride: stride });
        }
      } catch (e) { state.errors.push('IASetVertexBuffers: ' + e); }
      state.currentVertexBuffer = buffers.length ? buffers[0] : null;
      emit({ event: 'IASetVertexBuffers', startSlot: args[1].toUInt32(), buffers: buffers }, this);
    }
  });

  hookVtableSlot(vtable, 19, 'ID3D11DeviceContext::IASetIndexBuffer', {
    onEnter: function (args) {
      state.currentIndexBuffer = { pointer: hex(args[1]), format: args[2].toUInt32(), offset: args[3].toUInt32() };
      emit({ event: 'IASetIndexBuffer', indexBuffer: state.currentIndexBuffer }, this);
    }
  });

  hookVtableSlot(vtable, 17, 'ID3D11DeviceContext::IASetInputLayout', {
    onEnter: function (args) {
      state.currentInputLayout = hex(args[1]);
      emit({ event: 'IASetInputLayout', inputLayout: state.currentInputLayout }, this);
    }
  });

  hookVtableSlot(vtable, 44, 'ID3D11DeviceContext::RSSetViewports', {
    onEnter: function (args) {
      try {
        if (args[1].toUInt32() > 0 && !args[2].isNull()) {
          var vp = args[2];
          state.viewport = { topLeftX: vp.readFloat(), topLeftY: vp.add(4).readFloat(), width: vp.add(8).readFloat(), height: vp.add(12).readFloat(), minDepth: vp.add(16).readFloat(), maxDepth: vp.add(20).readFloat() };
          emit({ event: 'RSSetViewports', viewport: state.viewport }, this);
        }
      } catch (e) { state.errors.push('RSSetViewports: ' + e); }
    }
  });
  try { send({ type: 'hooks', hookedFunctions: state.hookedFunctions.slice() }); } catch (e) {}
}

function installSwapChainHooks(swap) {
  var vtable = swap.readPointer();
  // IDXGISwapChain::Present slot 8.
  hookVtableSlot(vtable, 8, 'IDXGISwapChain::Present', {
    onEnter: function (args) {
      this.syncInterval = args[1].toUInt32();
      this.flags = args[2].toUInt32();
    },
    onLeave: function (retval) {
      var hr = retval.toInt32();
      emit({ event: 'Present', syncInterval: this.syncInterval, flags: this.flags, hr: hr, frameIndex: state.frame }, this);
      state.frame += 1;
    }
  });
  try { send({ type: 'hooks', hookedFunctions: state.hookedFunctions.slice() }); } catch (e) {}
}

function pipelineState() {
  return {
    vertexShader: state.currentVS,
    pixelShader: state.currentPS,
    primitiveTopology: state.currentTopology,
    renderTargetView: state.currentRtv,
    vertexBuffer: state.currentVertexBuffer,
    indexBuffer: state.currentIndexBuffer,
    inputLayout: state.currentInputLayout,
    viewport: state.viewport
  };
}

function attachAll() {
  var ok = false;
  try {
    if (!findExport('d3d11.dll', 'D3D11CreateDeviceAndSwapChain') && Module.load) {
      try { Module.load('d3d11.dll'); } catch (e) { state.errors.push('Module.load d3d11.dll: ' + e); }
    }
    if (hookD3D11CreateDeviceAndSwapChain()) ok = true;
    hookD3D11CreateDevice();
  } catch (e) { state.errors.push('attachAll: ' + e); }
  return ok;
}

var attached = attachAll();
send({
  type: 'ready',
  platform: Process.platform,
  arch: Process.arch,
  pid: Process.id,
  d3d11Found: attached,
  hookedFunctions: state.hookedFunctions.slice(),
  error: attached ? null : 'D3D11CreateDeviceAndSwapChain export not found (d3d11.dll not loaded)'
});
