"""Review only: parse file PE imports/TLS and SDK COFF call evidence. No loads/attach."""
import hashlib
import ctypes
import json
from pathlib import Path
import re
import struct

OUT=Path(__file__).resolve().parent
ROOT=OUT.parents[2]
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def write(name,value):(OUT/name).write_text(json.dumps(value,indent=2)+'\n',encoding='utf-8')
# Documented SDK query in this audit process only. It resolves names without
# loading the queried implementation DLL. No target handle or remote query.
apiquery=ctypes.WinDLL('api-ms-win-core-apiquery-l2-1-0.dll')
query=apiquery.GetApiSetModuleBaseName
query.argtypes=[ctypes.c_char_p,ctypes.c_uint32,ctypes.c_wchar_p,ctypes.POINTER(ctypes.c_uint32)]
query.restype=ctypes.c_long
mapping={}
schemaPath=Path('C:/Windows/System32/apisetschema.dll')
schemaData=schemaPath.read_bytes();schemaPe=struct.unpack_from('<I',schemaData,60)[0]
sectionStart=schemaPe+24+struct.unpack_from('<H',schemaData,schemaPe+20)[0]
for section in range(struct.unpack_from('<H',schemaData,schemaPe+6)[0]):
    at=sectionStart+40*section
    if schemaData[at:at+8].rstrip(b'\0')==b'.apiset':
        offset=struct.unpack_from('<I',schemaData,at+20)[0]
        rawSize=struct.unpack_from('<I',schemaData,at+16)[0]
        namespace=schemaData[offset:offset+rawSize];break
else:raise AssertionError('No API-set metadata section')
version,size,flags,count,entries,hashOffset,hashFactor=struct.unpack_from('<7I',namespace)
assert version==6 and size<=len(namespace) and count<=10000
def schemaString(at,length):
    assert length%2==0 and at+length<=size
    return namespace[at:at+length].decode('utf-16-le').lower()
schema={}
for index in range(count):
    at=entries+24*index;f,nameAt,nameLength,hashedLength,valueAt,valueCount=struct.unpack_from('<6I',namespace,at)
    name=schemaString(nameAt,nameLength)+'.dll';values=[]
    assert valueCount<=64
    for i in range(valueCount):
        f,aliasAt,aliasLength,hostAt,hostLength=struct.unpack_from('<5I',namespace,valueAt+20*i)
        values.append({'importerAlias':schemaString(aliasAt,aliasLength),'host':schemaString(hostAt,hostLength)})
    assert name not in schema;schema[name]=values
kernel=ctypes.WinDLL('kernel32');kernel.GetModuleHandleW.argtypes=[ctypes.c_wchar_p];kernel.GetModuleHandleW.restype=ctypes.c_void_p
kernel.GetModuleFileNameW.argtypes=[ctypes.c_void_p,ctypes.c_wchar_p,ctypes.c_uint32];kernel.GetModuleFileNameW.restype=ctypes.c_uint32
def resolve(name):
    name=name.lower()
    if not name.startswith(('api-','ext-')):return name
    if name not in mapping:
        buffer=ctypes.create_unicode_buffer(260);length=ctypes.c_uint32()
        hr=query(name.encode('ascii'),260,buffer,ctypes.byref(length))
        values=schema.get(name,[]);defaults=[v['host'] for v in values if not v['importerAlias']]
        default=defaults[0] if len(defaults)==1 else None
        handle=kernel.GetModuleHandleW(name);loaded=ctypes.create_unicode_buffer(32768)
        actual=kernel.GetModuleFileNameW(handle,loaded,len(loaded)) if handle else 0
        ownHost=Path(loaded.value).name.lower() if actual else None
        if ownHost and default:assert ownHost==default,(name,ownHost,default)
        mapping[name]={'hresult':hex(hr&0xffffffff),'host':buffer.value.lower() if hr==0 else default,'length':length.value,
                       'schemaValues':values,'ownAlreadyLoadedHost':ownHost,
                       'method':'documented_query' if hr==0 else 'ON_DISK_V6_METADATA_DEFAULT_MAPPING',
                       'aliasesLimit':'Importer-specific alternatives retained; default graph is not a runtime binding trace.'}
    return mapping[name]['host']
class PE:
    def __init__(self,path):
        self.path=path;self.data=path.read_bytes();self.pe=self.u32(60)
        assert self.data[:2]==b'MZ' and self.data[self.pe:self.pe+4]==b'PE\0\0'
        self.opt=self.pe+24;self.wide=self.u16(self.opt)==0x20b;self.width=8 if self.wide else 4
        self.base=self.u64(self.opt+24) if self.wide else self.u32(self.opt+28)
        start=self.opt+self.u16(self.pe+20);self.sections=[]
        for n in range(self.u16(self.pe+6)):
            at=start+n*40;self.sections.append((self.u32(at+12),self.u32(at+8),self.u32(at+20),self.u32(at+16)))
    def u16(self,at):return struct.unpack_from('<H',self.data,at)[0]
    def u32(self,at):return struct.unpack_from('<I',self.data,at)[0]
    def u64(self,at):return struct.unpack_from('<Q',self.data,at)[0]
    def file(self,rva):
        for start,size,offset,raw in self.sections:
            if start<=rva<start+max(size,raw):
                assert rva-start<raw
                return offset+rva-start
        assert rva<self.u32(self.opt+60)
        return rva
    def string(self,rva):
        at=self.file(rva);end=self.data.index(0,at,at+4096)
        return self.data[at:end].decode('ascii')
    def directory(self,index):
        at=self.opt+(112 if self.wide else 96)+8*index
        return self.u32(at),self.u32(at+4)
    def imports(self,delay=False):
        rva,size=self.directory(13 if delay else 1);result=[]
        if not rva:return result
        at=self.file(rva);step=32 if delay else 20
        for n in range(1024):
            desc=at+n*step
            values=struct.unpack_from('<'+('8I' if delay else '5I'),self.data,desc)
            if not any(values):break
            if delay:
                assert values[0]&1;name,thunk=values[1],values[4]
            else:name,thunk=values[3],values[0] or values[4]
            symbols=[];pos=self.file(thunk)
            for t in range(65536):
                value=self.u64(pos+t*8) if self.wide else self.u32(pos+t*4)
                if not value:break
                symbols.append('#'+str(value&0xffff) if value&(1<<(self.width*8-1)) else self.string(value+2))
            result.append({'dll':self.string(name),'symbols':symbols})
        return result
    def tls(self):
        rva,size=self.directory(9)
        if not rva:return {'present':False,'callbacks':[]}
        at=self.file(rva);pointer=self.u64(at+24) if self.wide else self.u32(at+12);callbacks=[]
        if pointer:
            at=self.file(pointer-self.base)
            for n in range(128):
                value=self.u64(at+n*8) if self.wide else self.u32(at+n*4)
                if not value:break
                callbacks.append(hex(value-self.base))
        return {'present':True,'directoryRva':hex(rva),'callbacks':callbacks}

graph=[]
for arch,system,agent in [('x64',Path('C:/Windows/System32'),ROOT/'build/v0.3-n5-20260930/native/lib/agent/frida-agent.dll'),
                          ('x86',Path('C:/Windows/SysWOW64'),ROOT/'build/v0.3-n5-20260930/native/compat/frida-agent.dll')]:
    native=PE(agent);direct=native.imports();nodes={};queue=[i['dll'] for i in direct]
    while queue:
        name=queue.pop(0).lower()
        name=resolve(name)
        if not name or name in nodes:continue
        path=system/name
        if not path.exists():continue
        pe=PE(path);normal=pe.imports();delay=pe.imports(True)
        nodes[name]={'path':str(path),'sha256':sha(path),'normalImports':normal,'delayImports':delay}
        queue.extend(i['dll'] for i in normal)
    chains=[]
    for imported in direct:
        start=imported['dll'].lower();search=[([start],start)];seen=set()
        while search:
            chain,name=search.pop(0)
            if name in seen:continue
            seen.add(name)
            for dep in nodes.get(name,{}).get('normalImports',[]):
                importedName=dep['dll'].lower();target=resolve(importedName)
                if target=='ucrtbase.dll':
                    chains.append({'directImport':imported['dll'],'normalImportChain':['agent']+chain+[importedName,'ucrtbase.dll'] if importedName!=target else ['agent']+chain+[target]})
                    search=[];break
                if target in nodes:search.append((chain+([importedName,target] if importedName!=target else [target]),target))
    graph.append({'architecture':arch,'agent':str(agent),'agentSha256':sha(agent),'normalImports':direct,
                  'delayImports':native.imports(True),'entryRva':hex(native.u32(native.opt+16)),'tls':native.tls(),
                  'nodes':nodes,'crtChains':chains,
                  'limit':'Normal imports and local on-disk API-set default mappings only; delay imports excluded. GetApiSetModuleBaseName returns E_NOTIMPL on this host. Namespace interpretation corroborated against own loaded module queries when available. Importer aliases retained; no runtime graph or forwarded-procedure execution claim.'})
write('precise-import-graph.json',{'kind':'READ_ONLY_FILE_PE_GRAPH','targetAttach':False,'architectures':graph})
write('apiset-own-process-mapping.json',{'kind':'OWN_PROCESS_QUERY_AND_ON_DISK_METADATA_NOT_TARGET','targetAttach':False,'function':'GetApiSetModuleBaseName',
    'schemaPath':str(schemaPath),'schemaSha256':sha(schemaPath),'version':version,'namespaceEntries':count,'records':mapping})

compiled=[]
for arch in ['x86_64','x86']:
    for file,needle in [('gdbusconnection.c.obj','_g_dbus_initialize'),('gdbusprivate.c.obj','ensure_required_types'),('gdbusprivate.c.obj','g_socket_get_type'),
                        ('gsocket.c.obj','g_networking_init'),('gnetworking.c.obj','WSAStartup')]:
        report=OUT/'object-review'/f'{arch}-{file}.txt';owner='';calls=[]
        for n,line in enumerate(report.read_text().splitlines(),1):
            if re.match(r'^[_A-Za-z?][^\s]*:$',line):owner=line[:-1]
            if 'call ' in line and needle in line:calls.append({'function':owner,'line':n,'instruction':line.strip()})
        assert calls,(arch,file,needle)
        compiled.append({'architecture':arch,'report':str(report.relative_to(ROOT)),'reportSha256':sha(report),'calls':calls})
write('compiled-startup-chain.json',{'kind':'STATIC_DISASSEMBLY_AND_COFF_RELOCATION_NOT_RUNTIME_TRACE','records':compiled})
for item in graph:
    print(item['architecture'],'normal DLLs:',[i['dll'] for i in item['normalImports']])
    print('CRT chains:',[(c['directImport'],c['normalImportChain'][1:-1]) for c in item['crtChains']])
print('Compiled startup edges:',len(compiled),'reports')
