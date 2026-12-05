'use strict';
(() => {
    const $ = id => document.getElementById(id);
    const dialog = $('qrDialog'), video = $('preview');
    let stream = null, timer = null, epoch = 0, status = '', library;
    const maxPixels = 16_000_000;
    function message(key) {status = key; $('qrStatus').textContent = key ? window.ByNetQR.text(key) : '';}
    function stop() {
        epoch++; clearTimeout(timer);
        if (stream) stream.getTracks().forEach(track => track.stop());
        stream = null; video.pause(); video.srcObject = null; video.hidden = true;
        $('camera').disabled = false;
    }
    function engine() {
        if (!library) library = new Promise((resolve,reject) => {
            const s = document.createElement('script'); s.src = '/app/zxing.min.js';
            s.onload = () => resolve(window.ZXing); s.onerror = () => {library = null; reject(Error());}; document.head.append(s);
        });
        return library;
    }
    window.ByNetQRTools=Object.freeze({
        async encode(value) {
            if(typeof value!=='string'||value.length>2048)throw Error();
            const z=await engine();
            return new z.QRCodeWriter().encode(value,z.BarcodeFormat.QR_CODE,320,320,new Map());
        }
    });
    function decode(z, source, width, height) {
        const scale = Math.min(1,1400 / Math.max(width,height)), canvas = document.createElement('canvas');
        canvas.width = Math.max(1,Math.floor(width*scale)); canvas.height = Math.max(1,Math.floor(height*scale));
        const context = canvas.getContext('2d',{willReadFrequently:true});
        context.drawImage(source,0,0,canvas.width,canvas.height);
        const rgb = context.getImageData(0,0,canvas.width,canvas.height).data, gray = new Uint8ClampedArray(canvas.width*canvas.height);
        for (let i=0,j=0; i<gray.length; i++,j+=4) gray[i]=(rgb[j]+2*rgb[j+1]+rgb[j+2])>>>2;
        const luminance = new z.RGBLuminanceSource(gray,canvas.width,canvas.height);
        return new z.QRCodeReader().decode(new z.BinaryBitmap(new z.HybridBinarizer(luminance))).getText();
    }
    function got(text) {
        stop(); dialog.close(); window.ByNetQR.load(text);
    }
    $('scan').onclick = () => {
        if (!dialog.open) dialog.showModal();
        message(navigator.mediaDevices?.getUserMedia && isSecureContext ? '' : 'cameraOff');
    };
    $('closeQr').onclick = () => dialog.close();
    dialog.addEventListener('close',()=>{stop();message('');});
    window.addEventListener('pagehide',()=>{stop(); if(dialog.open)dialog.close();});
    document.addEventListener('visibilitychange',()=>{if(document.hidden && dialog.open) {stop();message('');}});
    window.addEventListener('bynet-language',()=>message(status));
    $('camera').onclick = async () => {
        stop(); const current = epoch;
        if (!isSecureContext || !navigator.mediaDevices?.getUserMedia) { message('cameraOff'); return; }
        $('camera').disabled = true;
        try {
            const z = await engine(); if(current!==epoch)return;
            const source = await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:'environment'},width:{ideal:1280}},audio:false});
            if (current !== epoch || !dialog.open) {source.getTracks().forEach(track=>track.stop());return;}
            stream = source; video.srcObject = source; video.hidden = false; await video.play();
            if(current!==epoch)return;
            message('scanning');
            const frame = () => {
                if (epoch !== current) return;
                let result = null;
                if (video.readyState >= 2 && video.videoWidth) {
                    try {result=decode(z,video,video.videoWidth,video.videoHeight);} catch {}
                }
                if (result !== null) got(result); else timer=setTimeout(frame,350);
            };
            frame();
        } catch { if(current===epoch){stop();message('cameraOff');} }
    };
    // Read PNG/JPEG dimensions before allocating an image decoder bitmap.
    function dimensions(data) {
        const v = new DataView(data);
        if(v.byteLength>=24 && v.getUint32(0)===0x89504e47 && v.getUint32(4)===0x0d0a1a0a && v.getUint32(12)===0x49484452)
            return [v.getUint32(16),v.getUint32(20)];
        if(v.byteLength<4 || v.getUint16(0)!==0xffd8)throw Error();
        for(let i=2;i+4<v.byteLength;) {
            if(v.getUint8(i++)!==255)throw Error(); while(i<v.byteLength&&v.getUint8(i)===255)i++;
            const marker=v.getUint8(i++), n=v.getUint16(i);
            if(n<2 || i+n>v.byteLength || marker===0xda || marker===0xd9)throw Error();
            if([0xc0,0xc1,0xc2].includes(marker) && n>=8)return [v.getUint16(i+5),v.getUint16(i+3)];
            i+=n;
        }
        throw Error();
    }
    $('pickImage').onclick=()=>$('image').click();
    $('image').onchange=async()=>{
        const f=$('image').files[0];$('image').value='';if(!f)return;
        stop();const current=epoch;let bitmap;
        try {
            if(f.size>5*1024*1024 || !f.size)throw Error();
            const [w,h]=dimensions(await f.arrayBuffer());if(!w||!h||w*h>maxPixels)throw Error();
            const z=await engine(); bitmap=await createImageBitmap(f);
            if(current!==epoch || !dialog.open)return;
            got(decode(z,bitmap,bitmap.width,bitmap.height));
        }catch {if(current===epoch)message('noQR');}
        finally{bitmap?.close();}
    };
})();
