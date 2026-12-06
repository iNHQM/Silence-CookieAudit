from common import *
def analyze(target):
    data=read_json(target)
    if not isinstance(data,list): raise ValueError('Expected an array of cookie attribute objects.')
    rows=[]
    for i,obj in enumerate(data[:1000],1):
        if not isinstance(obj,dict): continue
        ss=str(obj.get('sameSite','')).lower(); secure=obj.get('secure') is True; http=obj.get('httpOnly') is True
        notes=[]
        if not secure: notes.append('Secure missing or false')
        if not http: notes.append('HttpOnly missing or false; review if JavaScript access is necessary')
        if ss not in ('strict','lax','none'): notes.append('SameSite unspecified or invalid')
        if ss=='none' and not secure: notes.append('SameSite=None requires Secure')
        rows.append({'index':i,'secure':secure,'httpOnly':http,'sameSite':ss if ss in ('strict','lax','none') else 'unspecified','review':notes})
    return result({'Cookies reviewed':len(rows),'With review indicators':sum(bool(x['review']) for x in rows)},{'Attribute review':rows},['Only supplied attribute data is reviewed. Cookie names, values and domains are not exported. No browser extraction or session replay.'])

if __name__ == "__main__":
    raise SystemExit(cli('CookieAudit', 'Target Cookie Attributes JSON', analyze, optional=False, secret=False))
