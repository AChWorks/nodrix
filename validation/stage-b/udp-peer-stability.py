"""Synthetic UDP peer stability fixture; compare source after one response.

Run the receiver behind the selected forwarding engine and the sender at
its loopback entry. The receiver stays unconnected to count *all* valid
datagrams and separately counts those a socket connected to the initial
peer could accept. This does not measure generic UDP throughput.
"""
import collections,json,socket,struct,sys,time
role,port=sys.argv[1],int(sys.argv[2])
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
if role=='receiver':
    s.bind(('127.0.0.1',port));s.settimeout(8)
    data,first=s.recvfrom(65536);assert data==b'handshake'
    s.sendto(b'ack',first)
    counts=collections.Counter(); seq=set();same=set();deadline=time.monotonic()+4
    while time.monotonic()<deadline:
        s.settimeout(max(.01,deadline-time.monotonic()))
        try:d,peer=s.recvfrom(65536)
        except socket.timeout:break
        if len(d)!=1200:continue
        n=struct.unpack('!I',d[:4])[0]
        if d[4:]!=b'X'*1196:continue
        counts[str(peer)]+=1;seq.add(n)
        if peer==first:same.add(n)
    print(json.dumps({'first_peer':str(first),'sources':dict(counts),'received_unique':len(seq),'same_peer_unique':len(same),'would_connected_receiver_accept':len(same)}))
elif role=='sender':
    s.connect(('127.0.0.1',port));s.settimeout(5)
    s.send(b'handshake');assert s.recv(32)==b'ack'
    for i in range(209):
        s.send(struct.pack('!I',i)+b'X'*1196);time.sleep(.0095)
    print(json.dumps({'sent':209}))
else:
    raise SystemExit('expected receiver or sender')
