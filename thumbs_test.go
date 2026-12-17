package main

import (
	"bytes"
	"image"
	"image/color"
	"image/jpeg"
	stdpng "image/png"
	"net/http/httptest"
	"os"
	"testing"
)

func encodePNG(t *testing.T, img image.Image) []byte {
	var buf bytes.Buffer
	if err := stdpng.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestThumbnails(t *testing.T) {
	a, h := testApp(t)
	c := signIn(t, a)
	get := func(id string) *httptest.ResponseRecorder { return jsonReq(h, "GET", "/api/files/"+id+"/thumb", nil, c) }

	wide := image.NewRGBA(image.Rect(0, 0, 400, 200))
	for x := 0; x < 400; x++ {
		wide.Set(x, 50, color.RGBA{255, 0, 0, 255})
	}
	m := uploadOK(t, h, c, "/api/files", "wide.png", encodePNG(t, wide))
	rec := get(m.ID)
	if rec.Code != 200 || rec.Header().Get("Content-Type") != "image/jpeg" {
		t.Fatalf("thumb = %d %s", rec.Code, rec.Body)
	}
	img, err := jpeg.Decode(rec.Body)
	if err != nil || img.Bounds().Dx() != thumbSize || img.Bounds().Dy() != thumbSize/2 {
		t.Fatalf("thumb bounds %v, err %v", img.Bounds(), err)
	}
	if _, err := os.Stat(a.thumbPath(m.ID)); err != nil {
		t.Fatal("thumb not cached")
	}
	if rec := get(m.ID); rec.Code != 200 { // served from the cache
		t.Fatalf("cached thumb = %d", rec.Code)
	}

	small := uploadOK(t, h, c, "/api/files", "small.png", encodePNG(t, image.NewRGBA(image.Rect(0, 0, 10, 20))))
	if img, err := jpeg.Decode(get(small.ID).Body); err != nil || img.Bounds().Dx() != 10 {
		t.Errorf("small image was resized: %v %v", img.Bounds(), err)
	}

	// Decompression-bomb guard: refused from the header, before decoding the pixels.
	huge := uploadOK(t, h, c, "/api/files", "huge.png", encodePNG(t, image.NewGray(image.Rect(0, 0, 8000, 8000))))
	if rec := get(huge.ID); rec.Code != 422 {
		t.Errorf("huge image thumb = %d", rec.Code)
	}
	if rec := get(uploadOK(t, h, c, "/api/files", "bad.png", png).ID); rec.Code != 422 {
		t.Errorf("undecodable png thumb = %d", rec.Code)
	}
	if rec := get(uploadOK(t, h, c, "/api/files", "a.txt", []byte("hi")).ID); rec.Code != 404 {
		t.Errorf("text thumb = %d", rec.Code)
	}
	if rec := jsonReq(h, "GET", "/api/files/"+m.ID+"/thumb", nil, nil); rec.Code != 401 {
		t.Errorf("thumb without session = %d", rec.Code)
	}

	jsonReq(h, "DELETE", "/api/files/"+m.ID, nil, c)
	if _, err := os.Stat(a.thumbPath(m.ID)); !os.IsNotExist(err) {
		t.Error("thumb survived file delete")
	}
}
