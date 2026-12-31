// The world and portraits share a clock. Each projection gets its own depth,
// wind weights and pivot. No cross-dissolve between faces.
function createStage(images) {
  const layer = document.createElement('canvas');
  const gl = layer.getContext('webgl2', {alpha:true, premultipliedAlpha:true, antialias:false, depth:false});
  if (!gl) throw Error('请使用开启硬件加速的 Edge 或 Chrome 浏览器打开。');
  const shader = (type, src) => {
    const obj = gl.createShader(type);
    gl.shaderSource(obj, '#version 300 es\nprecision highp float;\n'+src);
    gl.compileShader(obj);
    if (!gl.getShaderParameter(obj, gl.COMPILE_STATUS)) throw Error(gl.getShaderInfoLog(obj));
    return obj;
  };
  const common=`
    uniform float t, p, beat, night, gust;
    uniform vec2 dims;
    const float PI=3.14159265;
    float sq(float a){ return a*a; }
    float bell(vec2 a){return exp(-dot(a,a));}
    float zone(float a, float b, float x){return smoothstep(a,b,x);}
    float mask(float a, float b, float x){return 1.-smoothstep(a,b,x);}
  `;
  const noiseCode=`
    uniform sampler2D seed;
    float noise(vec2 a){return texture(seed,a/256.).r;}
    float fb(vec2 a) {
      mat2 m=mat2(1.68,1.27,-1.27,1.68);
      return .50*noise(a)+.275*noise(m*a+3.)+.15*noise(m*m*a)+.075*noise(m*m*m*a+2.);
    }
    float curtain(vec2 s) {
      return p-.407-.113*(s.x-.76)+.118*(s.y-.58)
        +.016*sin(8.*s.x+4.*s.y+.35*sin(beat))
        +.034*(fb(s*vec2(11.,7.) + vec2(sin(beat),cos(beat)))-.5);
    }
  `;
  function program(vertex,fragment) {
    const id=gl.createProgram();
    gl.attachShader(id,shader(gl.VERTEX_SHADER,common+vertex));
    gl.attachShader(id,shader(gl.FRAGMENT_SHADER,common+noiseCode+fragment));
    gl.linkProgram(id);
    if(!gl.getProgramParameter(id,gl.LINK_STATUS))throw Error(gl.getProgramInfoLog(id));
    const locs={};
    return (values)=>{
      gl.useProgram(id);
      Object.entries(values).forEach(([name,v])=>{
        const l=locs[name]??(locs[name]=gl.getUniformLocation(id,name));
        if (l===null) return;
        if(typeof v==='number')gl.uniform1f(l,v);
        else if(typeof v==='string')gl.uniform1i(l,tex[v].unit);
        else if(v.length===2)gl.uniform2fv(l,v);
        else if(v.length===3)gl.uniform3fv(l,v);
        else gl.uniform4fv(l,v);
      });
    };
  }
  const tex={};
  gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL,true);
  function texture(key, src, repeat=false) {
    const unit=Object.keys(tex).length, obj=gl.createTexture();
    tex[key]={unit,obj};
    gl.activeTexture(gl.TEXTURE0+unit);
    gl.bindTexture(gl.TEXTURE_2D,obj);
    for (const a of [gl.TEXTURE_WRAP_S,gl.TEXTURE_WRAP_T])
      gl.texParameteri(gl.TEXTURE_2D,a,repeat?gl.REPEAT:gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MAG_FILTER,gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D,gl.TEXTURE_MIN_FILTER,key==='eye'?gl.LINEAR:gl.LINEAR_MIPMAP_LINEAR);
    if(repeat)gl.texImage2D(gl.TEXTURE_2D,0,gl.R8,256,256,0,gl.RED,gl.UNSIGNED_BYTE,src);
    else gl.texImage2D(gl.TEXTURE_2D,0,gl.RGBA,gl.RGBA,gl.UNSIGNED_BYTE,src);
    if(key!=='eye')gl.generateMipmap(gl.TEXTURE_2D);
  }
  let n=3213;
  texture('seed',Uint8Array.from({length:65536},()=> (n=Math.imul(1664525,n)+1013904223)>>>24),true);
  for(const k of ['sky','cosmos','astra','loong','tresses'])texture(k,images[k]);
  const eye=document.createElement('canvas');
  eye.width=620;eye.height=250;
  const ctx=eye.getContext('2d');
  texture('eye',eye);
  let oldOpen=-1;
  function drawEyes(open) {
    if(open===oldOpen)return;
    oldOpen=open;
    ctx.setTransform(1,0,0,1,-350,-480);
    ctx.clearRect(350,480,620,250);
    ctx.drawImage(images.astra,350,480,620,250,350,480,620,250);
    ctx.save();
    if(open<1) window.drawEyelids(ctx,open);
    ctx.restore();
    gl.activeTexture(gl.TEXTURE0+tex.eye.unit);
    gl.texSubImage2D(gl.TEXTURE_2D,0,0,0,gl.RGBA,gl.UNSIGNED_BYTE,eye);
  }
  // Two triangle grids: one for the full vista, one for the articulated layers.
  function grid(res) {
    const vao=gl.createVertexArray(); gl.bindVertexArray(vao);
    const pts=[],ids=[];
    for(let y=0;y<=res;y++)for(let x=0;x<=res;x++){
      pts.push(x/res,y/res);
      const i=x+y*(res+1);
      if(x<res&&y<res)ids.push(i,i+1,i+res+1,i+1,i+res+2,i+res+1);
    }
    gl.bindBuffer(gl.ARRAY_BUFFER,gl.createBuffer());
    gl.bufferData(gl.ARRAY_BUFFER,new Float32Array(pts),gl.STATIC_DRAW);
    gl.enableVertexAttribArray(0);gl.vertexAttribPointer(0,2,gl.FLOAT,false,0,0);
    gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER,gl.createBuffer());
    gl.bufferData(gl.ELEMENT_ARRAY_BUFFER,new Uint16Array(ids),gl.STATIC_DRAW);
    return ()=>{gl.bindVertexArray(vao);gl.drawElements(gl.TRIANGLES,ids.length,gl.UNSIGNED_SHORT,0);};
  }
  const quad=grid(1), mesh=grid(190);
  const plane=`
    layout(location=0) in vec2 coord;
    out vec2 s;
    void main(){s=coord;gl_Position=vec4(coord*vec2(2.,-2.)+vec2(-1.,1.),0.,1.);}
  `;
  const world=program(plane,`
    in vec2 s;
    uniform sampler2D dayTex, deepTex;
    out vec4 result;
    void main() {
      float a=dims.x/dims.y;
      vec2 crop=min(vec2(1),vec2(a/1.778,1.778/a));
      vec2 uv=(s-.5)*crop+.5;
      vec2 flow=vec2(sin(beat),cos(beat));
      vec2 neb=(uv-vec2(.25,.30))*(.94+.025*night)+vec2(.25,.30)+.009*flow;
      neb.x+=mix(-.38,.31,smoothstep(.57,1.28,a))*(1.-crop.x);
      vec3 space=texture(deepTex,neb).rgb;
      float gas=fb(s*vec2(6.,4.)+flow*1.45);
      space*=.90+.25*gas+.10*sin(29.*neb.x+12.*neb.y+beat*2.);
      float aurora=fb(vec2(neb.x*6.+1.2*flow.x,neb.y*2.+flow.y));
      float dist=neb.y-.91+.21*sin(4.9*neb.x+flow.x*.4)+.16*(gas-.5);
      space+=mix(vec3(.035,.025,.18),vec3(.015,.22,.30),aurora)*exp(-6.*abs(dist))*(.6+.6*gas);
      space+=vec3(.068,.016,.1)*smoothstep(.3,1.,s.y);
      // The night sky is behind two banks drifting outwards from the moon.
      vec2 lo=s-vec2(.34,.39);
      float bank=smoothstep(.055,.73,p);
      vec2 q=lo*vec2(1.,.8);
      float r=length(q);
      vec2 polar=q/max(.05,r);
      vec2 wind=vec2(.8*sin(beat),.5*cos(beat));
      float rough=fb(4.2*q+wind-polar*.6*bank);
      float crack=bank*1.57-.32-r+(.47-rough)*.45;
      float revealed=smoothstep(-.115,.10,crack);
      float depth=smoothstep(.1,.9,uv.y);
      vec2 cloud=(uv-.5)*(.912-.08*bank)+.5;
      cloud.x+=.021*flow.x*(.5+depth) - .105*bank*polar.x;
      cloud.y+=.018*flow.y - .054*bank*polar.y;
      cloud+=.006*(gas-.5);
      vec3 day=texture(dayTex,clamp(cloud,.001,.999)).rgb;
      day=mix(day,vec3(.82,.78,1.),.11);
      float shaft=atan(s.y+.04,(s.x+.09)*a);
      float ray=noise(vec2(shaft*21.+wind.x,0.))+.45*noise(vec2(shaft*86.+wind.x,3.));
      day+=max(0.,ray-.54)*.122*vec3(1.,.88,.63)*mask(.05,.9,length(s));
      day*=mix(vec3(1),vec3(.27,.32,.60),smoothstep(.09,.64,p));
      vec3 sky=mix(day,space,revealed);
      float edge=exp(-sq((crack+.045)/.136))*gust;
      sky+=vec3(.40,.49,.63)*edge*(.65+.62*rough);
      sky+=vec3(.09,.14,.27)*exp(-sq((p-.47)/.11));
      sky*=1.-.165*dot(s-.52,s-.52);
      result=vec4(sky,1.);
    }
  `);
  const portrait=program(`
    layout(location=0) in vec2 coord;
    uniform vec4 box;
    uniform float queen, mane, sway, tilt, nod, yaw;
    out vec2 uv, s;
    out float z;
    void main(){
      uv=coord;
      vec2 v=coord;
      float x=v.x,y=v.y;
      float h=mix(.68,.50,queen);
      vec2 center=vec2(.51,h);
      vec2 m=v-center;
      float head=mask(.78,1.05,y)*mask(.26,.52,abs(m.x));
      // Depth across cheekbones, nose, fringe, rear hair and collar.
      z=.139*bell(m/vec2(.275,.32))+.03*bell((m-vec2(0.,.035))/.058)
        -.08*smoothstep(.32,.55,abs(m.x));
      float tip=mask(.02,mix(.19,.128,queen),y)*mask(.08,.24,abs(x-.52));
      float strength=smoothstep(.164,.45,abs(m.x))*smoothstep(.22,.63,y);
      float strand=(.5+.5*sin(21.*x+5.*y));
      float wind=(.018+.008*strand)*sin(beat*4.-y*7.1+x*4.)+.011*sin(beat*7.-y*3.);
      float swing=sin(beat*6.-y*2.55)+.29*cos(beat*9.-y*1.2);
      // Hair locks are pinned to the skull and lag behind it in the wind.
      v.x+=tip*(.026*sin(beat*6.)+.006*cos(beat*10.)-.077*gust-.09*sway);
      v.y+=tip*(.006*sin(beat*5.)-.012*gust);
      vec2 hair=vec2(wind-.035*gust, .014*cos(beat*4.-x*11.)-.059*gust);
      // Pendulum for the ornament: stationary knot, swinging tip.
      vec2 knot=mix(vec2(.815,.535),vec2(.81,.435),queen);
      float fall=max(0.,v.y-knot.y);
      float ribbon=mask(.022,.071,abs(v.x-.817))*zone(.02,.128,fall)*mask(.275,.385,fall);
      v.x+=ribbon*fall*(.056*swing-.118*gust);
      // Anchor the bottom seam under the frame while the ends flow outwards.
      hair.y*=mask(.85,1.,y);
      v+=hair*strength*(1.-ribbon);
      // Taper each of the far-side locks into the second layer of loose hair.
      float end=mask(0.,.165,x)*zone(.38,.59,y)*queen;
      v.x-=end*(.026+.037*sq(sin(y*31.+.3*sin(beat*3.)))+.017*sin(beat*2.-y*8.));
      v.y+=end*(.05+.017*sin(beat*4.+x*7.));
      v+=vec2(yaw*z,nod*z);
      float roll=tilt*(1.-.87*smoothstep(.75,1.,y));
      float sn=sin(roll),cs=cos(roll);
      v=center+mat2(cs,sn,-sn,cs)*(v-center);
      v.y+=head*(.005*sin(beat*4.)+.025*sway);
      if(mane>.5) {
        float free=pow(1.-x,1.14);
        v=coord;
        v.y+=free*(.09*sin(beat*3.+x*5.)+.045*sin(beat*5.+x*9.+y*4.)-.35*gust);
        v.x+=free*(.03*sin(beat*3.+2.*y)-.08*gust);
        z=-.2-free*.2;
      }
      vec2 at=box.xy+box.zw*v;
      s=at/dims;
      gl_Position=vec4(2.*s.x-1.,1.-2.*s.y,0.,1.);
    }
  `,`
    in vec2 uv,s;
    in float z;
    uniform sampler2D person, lid;
    uniform float queen, mane, openEye;
    out vec4 result;
    void main() {
      float d=curtain(s)*(queen*2.-1.);
      if(d<-.02){result=vec4(0);return;}
      vec2 u=uv;
      vec2 px=uv*1254.;
      if(queen<.5){
        // Two drops fed by the same mouth, each with its own surface tension.
        float l=mask(12.,23.,abs(px.x-585.)),r=mask(12.,23.,abs(px.x-679.));
        float f=clamp((px.y-964.)/42.,0.,1.);
        float weight=f*mask(1000.,1044.,px.y);
        float drag=mask(.03,.22,p);
        u.y-=weight*((5.+5.*sin(beat*7.))*l+(4.+4.*sin(beat*6.+1.8))*r)*drag/1254.;
        u.y+=weight*max(l,r)*.006*(1.-drag);
      }
      vec4 c=texture(person,u);
      if(c.a<.002){result=vec4(0);return;}
      if(queen>.5 && mane<.5 && px.x>351. && px.x<969. && px.y>481. && px.y<729.) {
        c=texture(lid,(px-vec2(350.,480.))/vec2(620.,250.));
        vec2 e=px.x>660.?px-vec2(804.,602.):px-vec2(540.,648.);
        float iris=bell(e/vec2(36.,23.));
        float focus=exp(-sq((p-.899)/.064))*smoothstep(.37,.82,openEye);
        c.rgb+=vec3(.10,.19,.37)*iris*(focus+.28*openEye*(1.+sin(beat*5.)));
        c.rgb+=vec3(.28,.48,.68)*focus*bell(e/vec2(118.,2.5));
      }
      // Soften any cropped tips into the longer back locks.
      float taper=mix(.046,.105+.029*sin(uv.y*87.+3.*uv.x),queen);
      float fringe=mask(.0,taper,uv.x);
      c*=1.-fringe*smoothstep(.31,.51,uv.y);
      if(mane>.5){
        c*=mask(.71,.98,uv.x);
        c.rgb*=vec3(.72,.71,.88);
      }
      float lumin=dot(c.rgb,vec3(.299,.587,.114));
      if(queen>.5){
        float shade=.37*smoothstep(.05,1.,uv.y)+.13*uv.x;
        c.rgb*=vec3(.955-.41*shade,.953-.4*shade,1.-.11*shade);
        c.rgb+=lumin*vec3(.01,.027,.073);
        float edge=mask(.13,.36,uv.x)*.17;
        c.rgb+=vec3(.05,.22,.35)*edge*c.a;
      } else {
        c.rgb+=vec3(.038,.014,.008)*c.a;
      }
      float glint=exp(-sq((uv.x+.51*uv.y-.84-.45*sin(beat*2.))/.061));
      c.rgb+=c.a*vec3(.039,.038,.056)*glint*mask(.085,.145,z);
      c.rgb=mix(c.rgb,vec3(.89,.974,1.)*c.a,mask(.004,.074,d));
      result=c*smoothstep(-.016,.012,d);
    }
  `);
  const veil=program(plane,`
    in vec2 s;
    out vec4 result;
    void main(){
      float d=curtain(s);
      float n=fb(s*vec2(11.,6.)+vec2(p*16.,-p*12.));
      float haze=exp(-sq((d+.016*(n-.5))/.076));
      float x=exp(-sq(d/.026));
      float streak=exp(-sq((d+.005*(n-.5))/.0022));
      float alpha=min(1.,haze*(.26+.51*n)+x*.84);
      vec3 rgb=mix(vec3(.48,.6,1.),vec3(.94,.985,1.),n*.57+x*.5);
      result=vec4(rgb*alpha+vec3(.14,.18,.25)*streak,alpha)*gust;
    }
  `);
  function reset() {gl.clearColor(0,0,0,0);gl.clear(gl.COLOR_BUFFER_BIT);}
  function blit(out){out.drawImage(layer,0,0);}
  let shared;
  return {
    sky(out,frame) {
      const {w,h,t,p,beat,night,gust}=frame;
      if(w!==layer.width||h!==layer.height){layer.width=w;layer.height=h;gl.viewport(0,0,w,h);}
      shared={dims:[w,h],t,p,beat,night,gust,seed:'seed'};
      gl.disable(gl.BLEND);
      world({...shared,dayTex:'sky',deepTex:'cosmos'}); quad();
      blit(out);
    },
    cast(out,f){
      reset();
      gl.enable(gl.BLEND);gl.blendFunc(gl.ONE,gl.ONE_MINUS_SRC_ALPHA);
      const draw=(actor,queen,mane,box)=>{
        portrait({...shared,...actor,queen,mane,box,person:mane?'tresses':queen?'astra':'loong',
                  lid:'eye',openEye:f.openEye});
        mesh();
      };
      if(f.p>.20){
        drawEyes(f.openEye);
        draw(f.astra,1,1,f.mane);
        draw(f.astra,1,0,f.astra.box);
      }
      if(f.p<.70)draw(f.loong,0,0,f.loong.box);
      if(f.p>.08 && f.p<.72){veil(shared);quad();}
      blit(out);
    }
  };
}
