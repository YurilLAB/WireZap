[{"name":"api.get","templates":[{"kind":"fetch","method":{"t":"str","v":"GET"},"url":{"t":"concat","v":[{"t":"param","v":[0,0]},{"t":"str","v":"?x"}]},"contentType":{"t":"undef"},"body":{"t":"undef"}}],"returns":null}]
api.get('/a' + '/b'); for (var i = 0; i < 3; i++) api.get('/c/' + i);
