// Astra's upper and lower eyelids in the original 1254 px drawing space.
// The aperture is an actual hole in the painted lids: the gaze never scales.
(() => {
  const mix = (a, b, t) => a + (b - a) * t;
  const between = (a, b, t) => a.map((v, i) => mix(v, b[i], t));
  const eyes = [
    {
      x: 458, y: 655, d: 1,
      shut: [-2, 3, 31, 26, 80, 14, 137, -8],
      upper: [0, 0, 30, -22, 87, -32, 137, -11],
      lower: [0, 0, 27, 37, 65, 8, 137, -6],
      backing: 'M438 626 L463 619 L451 611 C473 616 486 611 502 611 C544 608 576 622 599 643 L599 658 Q558 667 518 683 Q473 701 454 687 Q444 677 439 660Z',
      edge: 'M388 651 Q416 653 448 634 L418 623 L454 626 L465 658 L444 673 L438 661 Q418 658 388 655Z',
      shade: ['#DEA3BE','#F4CBD9','#F9D8E2','#FBE1EB'],
      hair: [
        ['M381 618 H469 V682 H381Z', [412,650,441,647,
          '#fdfbff','#d6c1ed','#936daf','#775595','#9d80ba','#c6b4e2','#c8b5e2','#cdb7e0','#c0a2ca','#915e86','#62284b']],
        ['M434 620 Q436 645 437 664 L440 677 L444 679 L438 622Z','#6A375599'],
        ['M432 622 Q440 635 457 640 Q442 630 438 621Z','#fefaff'],
        ['M430 622 Q437 634 457 640 Q444 635 431 622Z','#9e78a6']
      ]
    },
    {
      x: 875, y: 587, d: -1,
      shut: [-2, 4, 31, 39, 100, 36, 164, 37],
      upper: [0, 0, 43, -12, 112, -2, 164, 37],
      lower: [0, 0, 25, 50, 79, 26, 164, 39],
      backing: 'M708 626 C735 587 796 563 833 562 L845 558 L854 564 L872 560 L882 574 L881 597 Q873 627 855 632 Q832 637 810 634 Q754 633 708 630Z',
      edge: 'M813 567 Q839 561 854 544 Q850 555 856 562 Q875 562 898 544 Q887 555 886 565 Q915 574 942 563 L942 569 L915 583 L904 602 L870 609 L858 573Z',
      shade: ['#D691AF','#F6CADA','#FADAE4','#FBE2E9'],
      hair: [
        ['M806 536 L904 535 L903 605 L784 593Z',[849,569,865,551,'#f7cbd4','#ebbdcb','#cd96ae','#965979']],
        ['M816 519 Q842 555 877 572 L904 585 L872 526Z','#a26684aa'],
        ['M820 522 Q843 554 883 573 L879 526Z','#fff8fc'],
        ['M821 522 Q847 555 886 573 L883 538Z','#cd9fc0'],
        ['M824 521 Q848 548 879 565 L875 536Z','#eddff5'],
        ['M878 523 Q882 558 882 577 Q886 597 877 612 L946 606 L947 538Z',
          [882,565,904,570,'#966ba9','#d1b7e0','#e3cff0','#d6c0e8','#c6a9d9','#dbbfeb','#faf8fc','#ffffff','#faf8ff']],
        ['M892 615 Q900 581 924 548 L950 541 L955 607Z',
          [907,564,925,574,'#faf9ff','#fbf7ff','#e8d4f6','#d8bce8','#f5eaff','#fbf7ff','#f5edfc']],
        ['M878 608 Q885 590 882 565 Q890 584 878 608Z','#834769b0']
      ]
    }
  ];

  function curve(p, a, reverse = false) {
    if (reverse) p.bezierCurveTo(a[4], a[5], a[2], a[3], a[0], a[1]);
    else p.bezierCurveTo(a[2], a[3], a[4], a[5], a[6], a[7]);
  }
  function path(a) {
    const p = new Path2D();
    p.moveTo(a[0], a[1]); curve(p, a); return p;
  }
  function cubic(c, t) {
    const s = 1-t;
    const pt = i => c[i]*s*s*s + 3*c[i+2]*s*s*t + 3*c[i+4]*s*t*t + c[i+6]*t*t*t;
    return [pt(0),pt(1)];
  }
  function ramp(g, colors) {
    colors.forEach((v,i) => g.addColorStop(i/(colors.length-1),v));
    return g;
  }
  function paintLocks(c,e) {
    // Reconstruct the locks underneath the original wide wing tips.
    c.save();
    c.clip(new Path2D(e.edge));
    for(const [p,shade] of e.hair) {
      const paint = Array.isArray(shade)
        ? ramp(c.createLinearGradient(...shade.slice(0,4)),shade.slice(4)) : shade;
      c.fillStyle = paint;
      c.fill(new Path2D(p));
    }
    c.restore();
  }
  function lid(c,e,t) {
    c.save();
    const alpha = c.globalAlpha;
    const fill = (path, col) => { c.fillStyle = col; c.fill(path); };
    const stroke = (path, color, width) => { c.lineWidth=width; c.strokeStyle=color; c.stroke(path); };
    const u = between(e.shut,e.upper,t), l = between(e.shut,e.lower,t);
    const k = e.d === 1 ? 1 : 1.26;
    const hole = new Path2D();
    hole.moveTo(u[0], u[1]); curve(hole, u);
    hole.lineTo(l[6], l[7]); curve(hole, l,true); hole.closePath();
    const boundary = new Path2D(e.backing);
    const mask = new Path2D();
    mask.rect(-60,-70,266,154);
    mask.addPath(hole);
    c.save();
    c.translate(e.x,e.y); c.scale(e.d,1);
    c.clip(mask,'evenodd');
    const local = new Path2D();
    local.addPath(boundary,new DOMMatrix([e.d,0,0,1,-e.d*e.x,-e.y]));
    const tilt = e.d === 1 ? -.13 : .20;
    const skin = ramp(c.createLinearGradient(-18,0,136,0),e.shade);
    c.lineJoin='round';
    for(const width of [15,11,8,6,4,2,1]) {
      c.globalAlpha=alpha*(width>10?.06:width>5?.17:.34);
      stroke(local,skin,width);
    }
    c.globalAlpha=alpha;
    c.clip(local);
    c.fillStyle = skin; c.fillRect(-45,-72,230,144);
    const shade = (x,y,w,h,stops) => {
      c.save(); c.translate(x,y); c.transform(w,w*tilt,0,h,0,0);
      c.fillStyle=ramp(c.createRadialGradient(0,0,0,0,0,1),stops);
      c.fillRect(-1,-1,2,2); c.restore();
    };
    shade(40,-18,93,32,['#F9CFDD','#FBD1DF88','#F8CBD900']);
    shade(74,30+74*tilt,111,32,['#FAD7E1','#F8D3DF99','#F8D3DF00']);
    const mid = cubic(u,.50);
    shade(mid[0],mid[1]-10,73*k,25,['#FFF1F5A0','#FDE7F075','#FFF5F700']);
    shade(2,2,45,33,['#C8819A99','#DB90A980','#E1A3BB00']);
    const fold = [u[0]+5,u[1]-9, u[2],u[3]-15, u[4],u[5]-16, u[6]-5,u[7]-8];
    const crease = path(fold);
    const creaseShade = ramp(c.createLinearGradient(3,0,u[6]-7,0),['#92426400','#BD688983','#BA698990','#BF688578','#AF678500']);
    stroke(crease,creaseShade,1.1);
    c.restore();

    c.translate(e.x,e.y); c.scale(e.d,1);
    c.save();
    const bottom = path(l);
    c.globalAlpha=alpha*Math.min(1,t*3);
    stroke(bottom,ramp(c.createLinearGradient(0,0,l[6],0),['#532049','#713358','#CC6B8E','#CD7A9680','#BC687800']),2.2);

    // Tapered lower lashes follow the lower lid's tangent as it rises.
    for(const step of [.08,.17,.24,.31,.39,.5,.60]) {
      const [x,y] = cubic(l,step), h=(1-step)*14;
      const lash=new Path2D(); lash.moveTo(x-3,y-1);
      lash.quadraticCurveTo(x-1,y+1,x-h*.67,y+h);
      lash.quadraticCurveTo(x+1,y+2,x+4,y-.8);
      fill(lash, '#8135589F');
    }
    c.restore();
    const top = path(u);
    const shadow=ramp(c.createLinearGradient(0,0,u[6],0),['#A341651C','#B4557920','#C7748B12','#C75B7700']);
    for(const width of [15,11,8,5,3]) stroke(top,shadow,width);
    const wingX=mix(-48,-65,t), wingY=e.d===-1 ? mix(-13,-21,t) : mix(-4,-2,t);
    const band = new Path2D();
    band.moveTo(wingX,wingY);
    band.bezierCurveTo(-26,wingY+5,-15,u[1]-(u[3]-u[1])*.28,u[0],u[1]);
    curve(band,u);
    const rim = [u[0]-4,u[1]-10, u[2],u[3]-14, u[4],u[5]-10,u[6],u[7]];
    curve(band,rim,true);
    band.bezierCurveTo(-20,rim[1]-(u[3]-u[1])*.25,-34,wingY,wingX,wingY);
    band.closePath();
    fill(band,ramp(c.createLinearGradient(-45,0,u[6],0),['#391134','#280D2C','#321031','#53203F','#8E334F']));
    stroke(band, '#3E132D98',.65);
    const strand = [u[0],u[1]-5,u[2],u[3]-11,u[4],u[5]-6,u[6],u[7]];
    const silk=path(strand);
    stroke(silk,ramp(c.createLinearGradient(0,0,u[6],0),['#39215644','#5D3A80BF','#604185CF','#AB849000']),2.4);
    const flare = Math.min(1,Math.max(0,(t-.43)/.51));
    for (let j=0;j<3;j++){
      const root=[.11,.23,.36][j]+(e.d===1 && j===1 ? .115*flare : 0);
      const [x,y]=cubic(u,root);
      const pen = new Path2D();
      const dx = mix([36,33,32][j],(e.d===1?[51,52,16]:[48,54,36])[j],flare);
      const dy = mix(3+j*2,-19-j*3.5,t)+(e.d===-1?-8:1)
        +flare*(e.d===1?[-7,-7,3]:[7,-8,-7])[j];
      pen.moveTo(x+10,y-7);
      pen.bezierCurveTo(x-9,y-8-7*t, x-dx*.65,y+dy+2+7*t, x-dx,y+dy);
      pen.bezierCurveTo(x-dx*.60,y+dy+5+16*t, x-4,y-2-4*t, x+9,y-4);
      pen.closePath();
      c.globalAlpha = j===(e.d===1?2:0) ? alpha*(1-flare*.96) : alpha;
      fill(pen,ramp(c.createLinearGradient(x-dx,0,x+8,0),['#36132F','#3D1945','#32104B']));
    }
    c.globalAlpha=alpha;
    const [hx,hy]=cubic(u,.57);
    const glint=ramp(c.createLinearGradient(hx-18,0,hx+18,0),['#BB9DF500','#FBEDFF','#BB9DF500']);
    const arc=new Path2D();
    arc.moveTo(hx-18,hy-7);
    arc.quadraticCurveTo(hx,hy-9,hx+18,hy-7);
    arc.quadraticCurveTo(hx,hy-5,hx-18,hy-7);
    fill(arc,glint);
    c.restore();
  }
  // Fade the whole finished overlay as a unit to preserve the original line art.
  const canvas = document.createElement('canvas');
  canvas.width = 1200;
  canvas.height = 450;
  const layer = canvas.getContext('2d');
  layer.setTransform(2,0,0,2,-720,-1000);
  const locks = canvas.cloneNode();
  const hair = locks.getContext('2d');
  hair.setTransform(2,0,0,2,-720,-1000);
  for(const e of eyes) paintLocks(hair,e);
  layer.filter='blur(3.5px)';
  layer.drawImage(locks,360,500,600,225);
  layer.filter='none';
  hair.drawImage(canvas,360,500,600,225);
  let previous = -1;
  window.drawEyelids = (ctx, open) => {
    if(open >= 1) return;
    const t = Math.max(0,open);
    if(previous !== t) {
      layer.clearRect(360,500,600,225);
      layer.drawImage(locks,360,500,600,225);
      for(const e of eyes) lid(layer,e,t);
      previous = t;
    }
    ctx.save();
    const amount = Math.min(1,(1-t)/.12);
    ctx.globalAlpha *= amount*amount*(3-2*amount);
    ctx.drawImage(canvas,360,500,600,225);
    ctx.restore();
  };
})();


