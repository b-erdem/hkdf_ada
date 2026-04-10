with Ada.Streams;

--  Generic HKDF (RFC 5869) for any HMAC function.
--
--  WARNING: This generic package is NOT analyzed by SPARK/gnatprove.
--  Generic formal subprograms have no contracts, so gnatprove skips
--  instantiated units.  For a SPARK-proved HKDF-SHA-256, use the
--  concrete HKDF_SHA256 package instead.

generic
   Hash_Length : Ada.Streams.Stream_Element_Offset;

   with procedure HMAC_Compute
     (Key     : Ada.Streams.Stream_Element_Array;
      Message : Ada.Streams.Stream_Element_Array;
      Digest  : out Ada.Streams.Stream_Element_Array);

package HKDF is

   pragma Pure;
   pragma SPARK_Mode (Off);

   use type Ada.Streams.Stream_Element_Offset;

   subtype PRK_Type is
     Ada.Streams.Stream_Element_Array (1 .. Hash_Length);

   procedure Extract (Salt : Ada.Streams.Stream_Element_Array;
                      IKM  : Ada.Streams.Stream_Element_Array;
                      PRK  : out PRK_Type)
     with Pre => Salt'Length <= Ada.Streams.Stream_Element_Offset'Last / 2
                and then IKM'Length <= Ada.Streams.Stream_Element_Offset'Last / 2;
   --  PRK = HMAC-Hash(salt, IKM)
   --  If Salt is empty, a string of Hash_Length zeros is used.

   procedure Expand (PRK  : PRK_Type;
                     Info : Ada.Streams.Stream_Element_Array;
                     OKM  : out Ada.Streams.Stream_Element_Array)
     with Pre => OKM'Length >= 1
                and then OKM'Length <= 255 * Hash_Length
                and then Info'Length <= Ada.Streams.Stream_Element_Offset'Last / 2
                           - Hash_Length - 1;
   --  OKM = HKDF-Expand(PRK, info, L)  where L = OKM'Length

end HKDF;
