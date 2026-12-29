import base64,copy,csv,io,json,os,re,sqlite3,sys,tempfile,unittest,zipfile
from datetime import datetime,timedelta
from zoneinfo import ZoneInfo
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app import create_app
from backup import backup,prune,restore
from verify import check_database,check_envelope
from cryptography.fernet import Fernet
from werkzeug.security import generate_password_hash
from PIL import Image,ImageDraw
class PlatformTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
  self.app=create_app({'TESTING':True,'DATA_DIR':str(self.root/'data'),'SECRET_KEY':'unit-test-secret-only','PUBLIC_URL':'https://example.test'})
  self.admin=self.app.test_client();self.driver=self.app.test_client()
  conn=sqlite3.connect(self.app.config['DB_PATH']);conn.execute('INSERT INTO users(username,password_hash) VALUES(?,?)',('tester',generate_password_hash('Test-password-only-123')));conn.commit();conn.close()
  self.admin.get('/admin/login')
  with self.admin.session_transaction() as s:self.csrf=s['csrf']
  self.assertEqual(self.admin.post('/admin/login',data={'csrf':self.csrf,'username':'tester','password':'Test-password-only-123'}).status_code,302)
  with self.admin.session_transaction() as s:self.csrf=s['csrf']
 def tearDown(self):self.temp.cleanup()
 def link(self):
  r=self.admin.post('/admin/invites',data={'csrf':self.csrf,'name':'conductor de prueba','document':'PRUEBA001','phone':'0000000000','branch':'bogota','dispatcher':'despachador ficticio'})
  self.assertEqual(r.status_code,200)
  return re.search(r'https://example.test(/f/[A-Za-z0-9_-]+)',r.text).group(1)
 def setup_driver(self):
  link=self.link();self.assertEqual(self.driver.get(link).status_code,302);ctx=self.driver.get('/api/context').json;self.token=ctx['csrf'];self.version=ctx['version'];return link
 def data(self):
  image=Image.new('RGB',(1000,360),'white');ImageDraw.Draw(image).line([(50,100),(500,200),(850,50)],fill='black',width=5);out=io.BytesIO();image.save(out,format='PNG')
  return {'nombre':'conductor de prueba','documento':'PRUEBA001','telefono':'0000000000','tipoDocumento':'Otro','ciudad':'bogotá','direccion':'prueba','pep':'No','relacionCargaLibre':'Sí','rol':'Conductor','tramite':'Nuevo','placa':'zzz000','modelo':'2020','tipoVehiculo':'NHR','trailer':'DO NOT KEEP','propio':'Sí','tenedor':'No','contacto':'ficticio','parentesco':'hermano','contactoTel':'0000000000','empresaA':'prueba a','empresaATel':'0000000000','empresaB':'prueba b','empresaBTel':'0000000000','version':self.version,'consent':True,'agreement':True,'declaration':True,'signature':'data:image/png;base64,'+base64.b64encode(out.getvalue()).decode()}
 def submit(self,data=None):return self.driver.post('/api/submit',json=data or self.data(),headers={'X-CSRF-Token':self.token,'User-Agent':'Automated fictitious test','X-Forwarded-For':'203.0.113.2'})
 def test_full_flow_integrity_filters_and_immutability(self):
  link=self.setup_driver();self.assertEqual(self.driver.post('/api/draft',json={'nombre':'prueba'},headers={'X-CSRF-Token':self.token}).status_code,200)
  res=self.submit();self.assertEqual(res.status_code,200,res.text);ident=res.json['id']
  self.assertEqual(self.submit().json['id'],ident)
  self.assertIn('SU FORMATO HA SIDO DILIGENCIADO',self.driver.get(res.json['receipt']).text)
  self.assertEqual(self.driver.get(res.json['receipt']+'/pdf').mimetype,'application/pdf')
  stranger=self.app.test_client();self.assertEqual(stranger.get(res.json['receipt']).status_code,403);self.assertEqual(stranger.get(link).status_code,410)
  for q in ['ZZZ000','CONDUCTOR','PRUEBA001']:self.assertIn(ident,self.admin.get('/admin?q='+q).text)
  self.assertNotIn(ident,self.admin.get('/admin?q=NOCOINCIDE').text)
  envelope=self.admin.get('/admin/records/'+ident+'/evidence').json
  self.assertEqual(envelope['payload']['data']['nombre'],'CONDUCTOR DE PRUEBA');self.assertNotIn('trailer',envelope['payload']['data']);self.assertFalse(envelope['payload']['evidence']['phone_verified']);self.assertEqual(envelope['payload']['evidence']['ip'],'127.0.0.1')
  self.assertNotIn('/f/',json.dumps(envelope))
  self.assertEqual(envelope['payload']['data']['pep'],'NO')
  self.assertEqual(envelope['payload']['data']['relacionCargaLibre'],'SÍ')
  self.assertEqual(envelope['payload']['schema_version'],3)
  policy=envelope['payload']['authorization'];self.assertEqual((policy['version'],policy['url']),('1','https://cargalibre.com.co/tratamiento-datos'));self.assertTrue(policy['text'].startswith('Autorizo a Cooperativa Carga Libre'))
  accepted=envelope['payload']['agreement'];self.assertEqual((accepted['version'],accepted['url']),('V01','https://cargalibre.com.co/acuerdo-seguridad-conductores/'));self.assertTrue(accepted['text'].startswith('Leí y acepto el Acuerdo de seguridad.'))
  receipt=self.driver.get(res.json['receipt']).text
  self.assertIn('Autorización aceptada',receipt);self.assertIn('Acuerdo de seguridad aceptado (versión V01)',receipt)
  self.assertIn('¿USTED ES UNA PERSONA EXPUESTA POLÍTICAMENTE (PEP)?',receipt)
  self.assertIn('CONTRAPARTE ACTIVA DE CARGA LIBRE?',receipt)
  pdf=self.driver.get(res.json['receipt']+'/pdf').data;check_envelope(envelope,self.app.config['PUBLIC_KEY'],pdf)
  bad=copy.deepcopy(envelope);bad['payload']['data']['nombre']='ALTERADO'
  with self.assertRaises(Exception):check_envelope(bad,self.app.config['PUBLIC_KEY'],pdf)
  with self.assertRaises(Exception):check_envelope(envelope,self.app.config['PUBLIC_KEY'],pdf+b'alterado')
  conn=sqlite3.connect(self.app.config['DB_PATH'])
  with self.assertRaises(sqlite3.IntegrityError):conn.execute('UPDATE records SET name=? WHERE id=?',('ALTERADO',ident))
  conn.rollback()
  with self.assertRaises(sqlite3.IntegrityError):conn.execute('DELETE FROM records')
  conn.rollback();conn.close()
  self.assertEqual(check_database(self.app.config['DB_PATH'],self.app.config['PUBLIC_KEY'])['records'],1)
 def test_validation_and_csrf(self):
  self.setup_driver()
  for key,value in [('telefono','123'),('contactoTel','12345abc90'),('declaration',False),('consent',False),('agreement',False),('agreement','true'),('modelo','1000'),('propio','INVALID')]:
   d=self.data();d[key]=value;self.assertEqual(self.submit(d).status_code,400,(key,self.submit(d).text))
  d=self.data();d['contacto2']='ALGUIEN';self.assertEqual(self.submit(d).status_code,400)
  d=self.data();d['signature']='data:image/png;base64,'+base64.b64encode(b'not png').decode();self.assertEqual(self.submit(d).status_code,400)
  self.assertEqual(self.driver.post('/api/submit',json=self.data()).status_code,403)
 def test_revocation_expiry_and_admin_protection(self):
  self.assertEqual(self.app.test_client().get('/admin').status_code,302)
  self.setup_driver();conn=sqlite3.connect(self.app.config['DB_PATH']);ident=conn.execute('SELECT id FROM invites LIMIT 1').fetchone()[0];conn.close()
  self.assertEqual(self.admin.post('/admin/invites/'+ident+'/revoke',data={'csrf':self.csrf}).status_code,302);self.assertEqual(self.submit().status_code,410)
  self.setup_driver();conn=sqlite3.connect(self.app.config['DB_PATH']);conn.execute('UPDATE invites SET expires=0');conn.commit();conn.close();self.assertEqual(self.submit().status_code,410)
 def test_backup_restore_is_real_and_encrypted(self):
  self.setup_driver();self.assertEqual(self.submit().status_code,200)
  key=Fernet.generate_key();file=self.root/'backup.enc';backup(self.root/'data',key,file)
  self.assertNotIn(b'CONDUCTOR',file.read_bytes());out=self.root/'restored';status=restore(file,key,out,self.app.config['PUBLIC_KEY']);self.assertEqual(status['records'],1)
  self.assertEqual(check_database(out/'cargalibre.sqlite3',self.app.config['PUBLIC_KEY'])['records'],1)
  with self.assertRaises(ValueError):restore(file,key,out,self.app.config['PUBLIC_KEY'])
  with self.assertRaises(Exception):restore(file,Fernet.generate_key(),self.root/'wrong-key',self.app.config['PUBLIC_KEY'])
 def test_prune_keeps_recent_backups(self):
  old=self.root/'cargalibre-old.enc';new=self.root/'cargalibre-new.enc';other=self.root/'nota.txt'
  for f in (old,new,other):f.write_bytes(b'x')
  os.utime(old,(0,0));os.utime(other,(0,0));prune(self.root)
  self.assertFalse(old.exists());self.assertTrue(new.exists());self.assertTrue(other.exists())
 def test_additional_declarations_reject_missing_or_invalid_values(self):
  self.setup_driver()
  for field in ['pep','relacionCargaLibre']:
   for invalid in [None,'','Tal vez',True,False,0,'SI']:
    with self.subTest(field=field,value=invalid):
     data=self.data()
     if invalid is None:data.pop(field)
     else:data[field]=invalid
     self.assertEqual(self.submit(data).status_code,400)
  conn=sqlite3.connect(self.app.config['DB_PATH'])
  self.assertEqual(conn.execute('SELECT COUNT(*) FROM records').fetchone()[0],0);conn.close()
 def test_additional_declarations_accept_yes_no_combinations(self):
  for pep,relation in [('Sí','Sí'),('Sí','No'),('No','Sí'),('No','No')]:
   with self.subTest(pep=pep,relation=relation):
    self.setup_driver();data=self.data();data.update(pep=pep,relacionCargaLibre=relation)
    result=self.submit(data);self.assertEqual(result.status_code,200,result.text)
    evidence=self.admin.get('/admin/records/'+result.json['id']+'/evidence').json
    self.assertEqual(evidence['payload']['data']['pep'],pep.upper())
    self.assertEqual(evidence['payload']['data']['relacionCargaLibre'],relation.upper())
    check_envelope(evidence,self.app.config['PUBLIC_KEY'],self.driver.get(result.json['receipt']+'/pdf').data)
 def test_additional_declarations_draft_and_form_version(self):
  self.setup_driver()
  self.assertEqual(self.driver.post('/api/draft',json={'pep':'Sí','relacionCargaLibre':'No'},headers={'X-CSRF-Token':self.token}).status_code,200)
  self.assertEqual(self.driver.get('/api/context').json['draft'],{'pep':'SÍ','relacionCargaLibre':'NO'})
  data=self.data();data['version']='obsolete-form-version';data.pop('agreement')
  self.assertEqual(self.submit(data).status_code,409)
 def test_filters_and_bulk_download(self):
  ids=[]
  for changes in [{'placa':'AAA111','pep':'Sí','relacionCargaLibre':'No','ciudad':'=1+1'},{'placa':'BBB222','tipoVehiculo':'MULA'}]:
   self.setup_driver();data=self.data();data.update(changes);res=self.submit(data);self.assertEqual(res.status_code,200,res.text);ids.append(res.json['id'])
  one,two=ids;today=datetime.now(ZoneInfo('America/Bogota')).date();day=lambda n:(today+timedelta(days=n)).isoformat()
  for query,expected in [({'pep':'SÍ'},{one}),({'relacion':'SÍ'},{two}),({'vehiculo':'MULA'},{two}),({'sucursal':'BOGOTA'},{one,two}),({'despachador':'OTRO'},set()),({'desde':day(-1),'hasta':day(1)},{one,two}),({'desde':day(2)},set()),({'hasta':day(-2)},set()),({'q':'AAA111','pep':'NO'},set())]:
   with self.subTest(query=query):
    page=self.admin.get('/admin',query_string=query);self.assertEqual(page.status_code,200);self.assertEqual({i for i in ids if i in page.text},expected)
  self.assertEqual(self.admin.get('/admin?desde=ayer').status_code,400)
  self.assertEqual(self.admin.get('/admin?hasta=9999-12-31').status_code,400)
  def export(client=self.admin,**form):return client.post('/admin/records/export',data={'csrf':self.csrf,**form})
  def content(response):
   self.assertEqual(response.status_code,200);archive=zipfile.ZipFile(io.BytesIO(response.data));self.assertIsNone(archive.testzip())
   return archive,list(csv.DictReader(io.StringIO(archive.read('resumen.csv').decode('utf-8-sig')),delimiter=';'))
  archive,rows=content(export(scope='all'));self.assertEqual({r['COMPROBANTE'] for r in rows},set(ids));self.assertEqual(len(archive.namelist()),3)
  archive,rows=content(export(scope='all',pep='SÍ'));self.assertEqual([r['COMPROBANTE'] for r in rows],[one]);self.assertEqual(rows[0]['CIUDAD'],"'=1+1")
  pdf=next(n for n in archive.namelist() if n.endswith('.pdf'));self.assertEqual(archive.read(pdf),self.admin.get('/comprobante/'+one+'/pdf').data)
  _,rows=content(export(scope='selected',ids=[two,two]));self.assertEqual([r['COMPROBANTE'] for r in rows],[two])
  self.assertEqual(export(scope='selected').status_code,400);self.assertEqual(export(scope='selected',ids=['CL-NOEXISTE']).status_code,404)
  self.assertEqual(self.admin.post('/admin/records/export',data={'scope':'all'}).status_code,403)
  with self.driver.session_transaction() as s:token=s['csrf']
  self.assertEqual(self.driver.post('/admin/records/export',data={'csrf':token,'scope':'all'}).status_code,302)
  self.assertIn('RECORD_BULK_EXPORTED',self.admin.get('/admin/records/'+one+'/history').text)
  with patch('app.EXPORT_LIMIT',1):self.assertEqual(export(scope='all').status_code,400)
 def test_fail_closed_production(self):
  with self.assertRaises(RuntimeError):create_app({'DATA_DIR':str(self.root/'prod'),'PRODUCTION':True,'SECRET_KEY':'secret','POLICY_APPROVED':False})
if __name__=='__main__':unittest.main()
